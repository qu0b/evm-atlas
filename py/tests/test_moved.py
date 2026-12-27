"""Offline tests for calls whose texts and lists stand where no encoder puts them."""

from __future__ import annotations

import random

import pytest
from test_abi_calls import (
    EVERYTHING,
    OWNER,
    Node,
    code_at,
    run_driver,
    steering_trace,
    together,
    verified_catalog,
)
from test_arguments import NESTED, filled, members, word
from test_behavior_truth import function, tree
from test_flow_truth import A

from evm_atlas import behavior_truth
from evm_atlas.abi_calls import MAX_TOGETHER, moved
from evm_atlas.arguments import FILLING, LONGEST, Arguments, encode, is_plain
from evm_atlas.behavior_truth import Execution, Outcome, Refusal, judge, replay_moved
from evm_atlas.call_truth import compare, shape
from evm_atlas.compile_rate import Compiled
from evm_atlas.skeleton_abi import keccak256_hex
from evm_atlas.steering import other_arguments

SELECTOR = b"\x01\x02\x03\x04"
TWO = members("uint256", "bytes", "bytes")
# The head has three words, the first text two, and the second one starts behind them.
GOOD = SELECTOR + encode(TWO, [9, b"abc", b"defg"])


def stands(shapes, data):
    """Where the offsets of the outermost texts and lists point."""
    return [offset for path, (_, offset) in Arguments(shapes, data).stands.items() if not path[1:]]


def test_a_text_stands_where_its_offset_says():
    first, second = word(3) + b"abc".ljust(32, b"\0"), word(4) + b"defg".ljust(32, b"\0")
    made = Arguments(TWO, GOOD)
    assert GOOD == SELECTOR + word(9) + word(96) + word(160) + first + second
    assert made.stands == {(1,): (4, 96), (2,): (4, 160)}
    # Others follow it, and what lies in front of it belongs to nothing.
    assert made.moved({(1,): 101}) == (
        SELECTOR + word(9) + word(101) + word(165) + FILLING[:5] + first + second
    )
    assert made.moved({(2,): 96}) == SELECTOR + word(9) + word(160) + word(96) + second + first
    # Where there is enough room in front of it, they stay.
    assert made.moved({(2,): 165}) == (
        SELECTOR + word(9) + word(96) + word(165) + first + FILLING[:5] + second
    )
    assert made.moved({(1,): 159}) == (
        SELECTOR + word(9) + word(159) + word(223) + FILLING[:63] + first + second
    )
    both = {(1,): 96, (2,): 96}
    assert made.moved(both) == SELECTOR + word(9) + word(96) * 2 + first


@pytest.mark.parametrize("seed", range(40))
def test_moved_data_has_the_same_values(seed):
    rng = random.Random(seed)
    params = rng.choice([EVERYTHING, [NESTED, *EVERYTHING, NESTED]])
    shapes = [shape(param) for param in params]
    values = [filled(rng, item) for item in shapes]
    made = Arguments(shapes, SELECTOR + encode(shapes, values) + b"behind")
    some = rng.sample(list(made.stands.items()), min(8, len(made.stands)))
    for path, (_, offset) in some:
        level = [at for other, (_, at) in made.stands.items() if other[:-1] == path[:-1]]
        for place in {min(level), offset + rng.randrange(1, 99)} - {offset}:
            data = made.moved({path: place})
            assert compare(shapes, data[4:]) == "unread" and not is_plain(shapes, data)
            again = Arguments(shapes, data)
            assert (again.values, again.behind) == (values, b"behind")
            assert again.stands[path][1] == place
            assert again.moved({}) == data, "what is written can be read"
            if place < offset:  # otherwise a short one may stand in front of it now
                assert again.moved({path: offset}) == made.data, "and moved back"
    assert made.moved({}) == made.data and is_plain(shapes, made.data)


def test_changes_keep_the_place():
    made = Arguments(TWO, Arguments(TWO, GOOD).moved({(2,): 200}))
    longer = made.written({(2,): 40, (0,): 8})
    assert Arguments(TWO, longer).values == [8, b"abc", b"defg" + FILLING[4:40]]
    assert stands(TWO, longer) == [96, 200]
    # The first one does not fit in front of it any more.
    longer = made.written({(1,): 80})
    assert Arguments(TWO, longer).values == [9, b"abc" + FILLING[3:80], b"defg"]
    assert stands(TWO, longer) == [264, 200]
    # And two that stand in the same place cannot get two lengths.
    both = Arguments(TWO, made.moved({(1,): 96, (2,): 96}))
    assert both.values == [9, b"abc", b"abc"]
    longer = both.written({(1,): 5})
    assert Arguments(TWO, longer).values == [9, b"abc" + FILLING[3:5], b"abc"]
    assert is_plain(TWO, longer)


def test_only_data_that_every_decoder_reads_is_valid():
    made = Arguments(TWO, GOOD)
    assert made.moved({(1,): LONGEST["bytes"] + 1}) is made.moved({(1,): -1}) is None
    # There the number 9 is a length, and the next word is what the text says.
    inside = Arguments(TWO, made.moved({(1,): 0}))
    assert inside.values == [9, word(0)[:9], b"defg"]
    # At the second word stands the offset of the first text itself, and behind it that of the other one,
    # which is alone now.
    assert Arguments(TWO, made.moved({(1,): 32})).values[1] == word(96)
    huge = Arguments(TWO, SELECTOR + encode(TWO, [1 << 200, b"abc", b""]))
    assert huge.moved({(1,): 0}) is None, "no text is that long"
    accounts = members("address[]", "uint256", "uint256")
    given = [[], 1, 1 << 160]
    assert Arguments(accounts, SELECTOR + encode(accounts, given)).moved({(0,): 32}) is None


def test_values_that_share_their_data_are_not_read_forever():
    # Each list has 200 times the next one, which are 200**4 numbers in 26 KB.
    level = word(200) + word(200 * 32) * 200
    data = word(32) + level * 3 + word(200) + word(7) * 200
    with pytest.raises(ValueError, match="more values than data"):
        Arguments(members("uint256[][][][]"), SELECTOR + data)
    # And here are 200 texts, all of them the same one with 6400 bytes.
    data = word(32) + word(200) + word(200 * 32) * 200 + word(6400) + bytes(6400)
    with pytest.raises(ValueError, match="more values than data"):
        Arguments(members("bytes[]"), SELECTOR + data)
    assert Arguments(TWO, GOOD).moved({(1,): 96, (2,): 96}) is not None


def test_good_calls_are_moved_in_each_way():
    found = moved([GOOD], TWO)
    places = [stands(TWO, data) for data in found]
    assert len(set(found)) == len(found) <= 2 * MAX_TOGETHER and GOOD not in found
    assert all(compare(TWO, data[4:]) in ("fit", "unread") for data in found)
    assert [128, 192] in places and [96, 165] in places  # further behind
    assert [160, 96] in places  # the other way around
    assert [96, 96] in places  # in the same place
    assert any(place < 96 for pair in places for place in pair)  # in the head
    assert moved([], TWO) == []
    assert moved([SELECTOR + word(5)], members("uint256")) == []


def test_a_large_number_next_to_a_text_is_no_way_out():
    """In the head, the numbers are the lengths. If none is small, one call gets ones."""
    names = members("uint256", "bytes")
    calls = [SELECTOR + encode(names, [1 << 99, b"abc"])]
    inside = [Arguments(names, data) for data in moved(calls, names) if stands(names, data) < [64]]
    assert [0] in [stands(names, made.data) for made in inside]
    (made,) = (made for made in inside if stands(names, made.data) == [0])
    assert made.values[0] == 1 and len(made.values[1]) == 1


def test_each_text_is_moved_even_if_there_are_many():
    names = members(*["bytes"] * 5)
    calls = [SELECTOR + encode(names, [bytes([n]) * size for n in range(5)]) for size in (3, 0)]
    usual, seen = (160, 224, 288, 352, 416), {at: set() for at in range(5)}
    for data in moved(calls, names):
        for at, (now, before) in enumerate(zip(stands(names, data), usual, strict=True)):
            seen[at].add(now - before > 0)
    assert all(True in ways for ways in seen.values())


def compared(name, left, right, data=GOOD, shapes=TWO):
    found = other_arguments([(7, name, f"{left:x}", f"{right:x}", 1, 0)], shapes, [data])
    return [stands(shapes, other) for other in found]


def test_a_text_goes_where_the_code_asks_for_it():
    # The code sees the offset, the place of the length, or that of the first byte.
    for before in (0, 4, 36):
        assert [300, 96] in compared("EQ", before + 96, before + 300)
        assert [96, 300] in compared("EQ", before + 300, before + 160)
        assert [128, 192] in compared("EQ", before + 96, before + 128)
        # Where it stands already, any other place will do.
        assert ([128, 192] if before else [0, 96]) in compared("EQ", before + 96, before + 96)
    assert [97, 161] in compared("GT", 100, 100)  # one byte further
    both = compared("EQ", 100, 164)
    assert [160, 96] in both and [160, 160] in both, "the code may ask whether they share a place"
    # Any number can be a sum with a length in it. That is less certain, and there are many.
    lengths = SELECTOR + encode(TWO, [9, b"a" * 40, b"b" * 41])
    assert compared("EQ", 100, 397, lengths)[0] == [393, 96]
    assert {tuple(places) for places in compared("EQ", 100, 1 << 60)} <= {(96, 160)}, "too far"
    # Without a branch in between, both comparisons have to become true at once.
    asked = [(1, "EQ", f"{100:x}", f"{292:x}", 1, 0), (2, "EQ", f"{548:x}", f"{164:x}", 1, 0)]
    assert stands(TWO, other_arguments(asked, TWO, [GOOD])[0]) == [288, 544]
    # A second step starts from there.
    data = Arguments(TWO, GOOD).moved({(1,): 300})
    other = other_arguments([(7, "EQ", "9", "7", 1, 0)], TWO, [data])[0]
    assert stands(TWO, other) == [300, 96] and Arguments(TWO, other).values[0] == 7


class Places(Node):
    """Runs codes that are functions of the calldata."""

    def __init__(self, codes):
        super().__init__({})
        self.codes = codes

    def run(self, method, params):
        if (traced := steering_trace(params[2])) is not None:
            return traced
        overrides = params[2]["stateOverrides"]
        made = run_driver(bytes.fromhex(overrides[params[0]["to"]]["code"][2:]), 1, 1)
        self.requests += [data for *_, data in made]
        code = self.codes[code_at(overrides, A)]
        found = [code(data) for *_, data in made]
        return together(
            *(("0x", {"error": "no"}) if v is None else (f"0x{int(v):064x}", {}) for v in found)
        )


def offset_of(data):
    return int.from_bytes(data[4:36], "big")


def answer(value, succeeded=True):
    return Outcome(succeeded, f"0x{value:064x}", [], {})


@pytest.mark.parametrize(
    ("condition", "verdict"),
    [
        (lambda data: 7, "same"),
        (lambda data: 7 + (offset_of(data) != 64), "wrong"),
        (lambda data: 7 + (offset_of(data) > int.from_bytes(data[36:68], "big")), "wrong"),
        (lambda data: 7 + (data[4:36] == data[36:68]), "wrong"),
        (lambda data: 7 + (offset_of(data) < 64), "wrong"),
    ],
)
def test_a_body_that_does_not_ask_for_the_place_is_noticed(condition, verdict):
    names = members("bytes", "bytes")
    good = Execution(9, A, OWNER, 0, SELECTOR + encode(names, [b"abc", b"de"]))
    pairs = [
        (good._replace(data=SELECTOR), [answer(0, False)] * 2),
        (good._replace(value=1), [answer(7)] * 2),
        (good._replace(data=b"lost"), Refusal("x")),
        (good, [answer(7)] * 2),
    ]
    node = Places({"0x01": condition, "0x02": lambda data: 7})
    found = replay_moved(node, pairs, names, b"\x01", b"\x02")
    assert judge(pair for _, pair in found) == verdict
    assert all(call.value == 0 and call.sender == OWNER for call, _ in found)
    assert replay_moved(node, pairs[:3], names, b"\x01", b"\x02") == []
    # Calls that stand elsewhere already are no start.
    away = good._replace(data=Arguments(names, good.data).moved({(0,): 99}))
    assert replay_moved(node, [(away, [answer(7)] * 2)], names, b"\x01", b"\x02") == []


def test_a_function_that_refuses_all_usual_calls_may_want_another_place():
    names = members("bytes")
    good = Execution(9, A, OWNER, 0, SELECTOR + encode(names, [b"abc"]))
    codes = {"0x01": lambda data: 7 if offset_of(data) < 32 else None, "0x02": lambda data: None}
    pairs = [(good, [answer(0, False)] * 2)]
    found = replay_moved(Places(codes), pairs, names, b"\x01", b"\x02")
    assert judge(pair for _, pair in found) == "wrong"
    # If some are accepted, only those are a start.
    other = good._replace(data=SELECTOR + encode(names, [b"defg"]))
    found = replay_moved(Places(codes), [*pairs, (other, [answer(7)] * 2)], names, b"\x02", b"\x02")
    assert {Arguments(names, call.data).values[0] for call, _ in found} <= {b"defg", b""}


def test_every_moved_call_is_made():
    names = members(*["bytes"] * 5)
    good = Execution(9, A, OWNER, 0, SELECTOR + encode(names, [b"abc"] * 5))
    datas = moved([good.data], names)
    assert len(datas) > MAX_TOGETHER, "they do not fit into one transaction"
    node = Places({"0x01": lambda data: 7, "0x02": lambda data: 7 + (data == datas[-1])})
    found = replay_moved(node, [(good, [answer(7)] * 2)], names, b"\x01", b"\x02")
    assert [call.data for call, _ in found] == datas
    assert [pair[0] == pair[1] for _, pair in found] == [True] * (len(datas) - 1) + [False]


TEXTS = {name: keccak256_hex(f"{name}(bytes)")[:10] for name in ("right", "wrong")}


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_the_report_counts_bodies_that_hold_for_one_place_only(tmp_path, monkeypatch, split):
    abi = [{"type": "function", "name": name, "inputs": [{"type": "bytes"}]} for name in TEXTS]
    abi.append({"type": "function", "name": "plain", "inputs": [{"type": "uint256"}]})
    db = verified_catalog(tmp_path / "verified.db", [(b"\x01\x02", abi, "0.8.28")], split)
    names = {**TEXTS, "plain": keccak256_hex("plain(uint256)")[:10]}
    bodies = [function(name, selector, 1) for name, selector in names.items()]
    skeleton = Compiled(None, runtime=b"\xaa", ast=tree(*bodies))
    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    monkeypatch.setattr(behavior_truth, "compile_skeleton", lambda *_: skeleton)

    def original(data):
        return 7 + (data[:4].hex() == TEXTS["wrong"][2:] and offset_of(data) != 32)

    node = Places({"0x0102": original, "0xaa": lambda data: 7})
    report = behavior_truth.evaluate_behavior(db, tmp_path / "evm-atlas", node)
    assert (report["same"], report["wrong"]) == (2, 1)
    expected = {"same": 1, "wrong": 1, "idle": 0, "not_replayed": 0}  # `plain` has nothing to move
    assert report["moved"] == expected
    assert [stratum["moved"] for stratum in report["by_stratum"].values()] == [expected]
    if split == "dev":
        (failure,) = report["failures"]
        assert failure["selector"] == TEXTS["wrong"]
        assert int(failure["data"][10:74], 16) != 32
    else:
        assert "failures" not in report
