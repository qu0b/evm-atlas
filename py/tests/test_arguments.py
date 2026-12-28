"""Offline tests for calldata that is read as values and written again."""

from __future__ import annotations

import random

import pytest
from test_abi_calls import EVERYTHING

from evm_atlas.abi_calls import make_calls
from evm_atlas.arguments import FILLING, LONGEST, Arguments, decode, encode, places
from evm_atlas.call_truth import compare, shape

NESTED = {
    "type": "tuple[]",
    "components": [{"type": "address"}, {"type": "bytes[]"}, {"type": "uint256[2][]"}],
}


def members(*names):
    return [shape({"type": name}) for name in names]


def filled(rng, item):
    """A value of this shape, whose texts and lists are longer than those of made-up calls."""
    kind, _, detail = item
    if kind == "word":
        return rng.choice([0, 1 << 255 if detail.startswith("bytes") else 1])
    if kind == "bytes":
        return rng.randbytes(rng.randrange(70))
    if kind == "tuple":
        return [filled(rng, part) for part in detail]
    count, part = (detail[1], detail[0]) if kind == "array" else (rng.randrange(5), detail)
    return [filled(rng, part) for _ in range(count)]


@pytest.mark.parametrize("params", [[], EVERYTHING, [NESTED, *EVERYTHING, NESTED]])
def test_what_is_written_can_be_read(params):
    shapes = [shape(param) for param in params]
    for seed in range(20):
        rng = random.Random(seed)
        values = [filled(rng, item) for item in shapes]
        data = encode(shapes, values)
        assert compare(shapes, data) == "fit"
        behind = rng.randbytes(rng.choice([0, 1, 33]))
        assert decode(shapes, bytes(4) + data + behind, 4) == (values, 4 + len(data))
        same = Arguments(shapes, bytes(4) + data + behind)
        assert same.behind == behind and same.written({}) is None, "nothing has changed"


def test_calls_that_are_made_up_can_be_read():
    shapes = [shape(param) for param in EVERYTHING]
    for seed in map(str, range(20)):
        for _, data in make_calls("0x11223344", EVERYTHING, [5], seed):
            arguments = Arguments(shapes, data)
            assert data == data[:4] + encode(shapes, arguments.values) + arguments.behind


def word(value):
    return value.to_bytes(32, "big")


@pytest.mark.parametrize(
    ("names", "data"),
    [
        (["uint256"], bytes(31)),
        (["bytes"], word(0)),  # points to itself
        (["bytes"], word(64) + bytes(64)),  # leaves a gap
        (["bytes"], word(32) + word(33) + bytes(32)),
        (["bytes", "bytes"], word(64) + word(64) + word(0)),  # both are the same one
        (["uint256[]"], word(32) + word(2) + bytes(32)),
        (["uint256[]"], word(32) + word(2**256 - 1) + bytes(64)),
        (["bytes[]"], word(32) + word(1) + word(64) + bytes(64)),
    ],
)
def test_data_that_no_encoder_writes_is_refused(names, data):
    with pytest.raises(ValueError):
        decode(members(*names), data)


def test_a_text_at_the_end_needs_no_zeros_behind_it():
    data = word(32) + word(3) + b"abc"
    assert decode(members("bytes"), data) == ([b"abc"], 96)
    assert Arguments(members("bytes"), bytes(4) + data).written({(0,): 4}) == bytes(4) + word(
        32
    ) + word(4) + (b"abc" + FILLING[3:4]).ljust(32, b"\0")


def test_lists_that_share_their_items_do_not_take_forever():
    # Each of the lists claims to hold all others, which are 200**4 items in 6 KB.
    data = word(32) + word(200) + b"".join(word(0) for _ in range(200))
    with pytest.raises(ValueError):
        decode(members("uint256[][][][]"), data)


def test_each_word_and_each_length_has_a_place():
    values = [7, b"abc", [[1, 2], [3, 4]], [5, b""]]
    pair = {"type": "tuple", "components": [{"type": "uint8"}, {"type": "string"}]}
    shapes = [*members("uint256", "bytes", "bool[2][]"), shape(pair)]
    assert places(shapes, values) == [
        ((0,), "uint256", 7),
        ((1,), "bytes", 3),
        ((2,), "list", 2),
        ((2, 0, 0), "uint1", 1),
        ((2, 0, 1), "uint1", 2),
        ((2, 1, 0), "uint1", 3),
        ((2, 1, 1), "uint1", 4),
        ((3, 0), "uint8", 5),
        ((3, 1), "bytes", 0),
    ]


def changed(names, values, changes, size=None):
    shapes = members(*names)
    data = Arguments(shapes, b"\x01\x02\x03\x04" + encode(shapes, values)).written(changes, size)
    if data is None:
        return None
    assert data[:4] == b"\x01\x02\x03\x04"
    found, end = decode(shapes, data, 4)
    return found if end == len(data) else (found, data[end:])


def test_texts_and_lists_get_other_lengths():
    names = ["bytes", "address[]", "uint8"]
    values = [b"abc", [8, 9], 7]
    assert changed(names, values, {(0,): 2}) == [b"ab", [8, 9], 7]
    assert changed(names, values, {(0,): 5, (2,): 6}) == [b"abc" + FILLING[3:5], [8, 9], 6]
    assert changed(names, values, {(1,): 5}) == [b"abc", [8, 9, 8, 9, 8], 7]
    assert changed(names, values, {(1,): 0, (1, 1): 1}) == [b"abc", [], 7]
    assert changed(names, values, {(1,): 3, (1, 1): 1}) == [b"abc", [8, 1, 8], 7]
    # What does not fit is left out, and nothing is left if that was all.
    assert changed(names, values, {(0,): LONGEST["bytes"] + 1, (2,): 6}) == [b"abc", [8, 9], 6]
    assert changed(names, values, {(1,): LONGEST["list"] + 1}) is None
    assert changed(names, values, {(2,): 256}) is changed(names, values, {(1, 0): 1 << 160}) is None


@pytest.mark.parametrize("name", ["address", "bool", "int8", "bytes4", "function", "uint256[2]"])
def test_an_empty_list_grows_by_valid_items_that_are_not_zero(name):
    shapes = members(name + "[]")
    data = Arguments(shapes, bytes(4) + encode(shapes, [[]])).written({(0,): 3})
    assert compare(shapes, data[4:]) == "fit"
    ((first, *rest),), _ = decode(shapes, data, 4)
    assert rest == [first, first] and all(first if isinstance(first, list) else [first])


def test_the_data_behind_the_arguments_gets_another_size():
    assert changed(["uint8"], [7], {}, 4 + 32 + 5) == ([7], FILLING[:5])
    # Decoders look at the size of the arguments themselves and what is less, each in its own way.
    assert [changed(["uint8"], [7], {}, 36 + more) for more in (-1, 0, 1)] == [None] * 3
    assert changed(["uint8"], [7], {}, 36 + LONGEST["bytes"] + 1) is None
    shapes = members("uint8")
    longer = Arguments(shapes, bytes(4) + word(7) + b"abcdef")
    assert longer.written({(0,): 8}) == bytes(4) + word(8) + b"abcdef"
    assert longer.written({}, 36 + 3) == bytes(4) + word(7) + b"abc"
    assert longer.written({}, 36 + 8) == bytes(4) + word(7) + b"abcdef" + FILLING[:2]
