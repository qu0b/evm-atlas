"""Make up calls to verified contracts from their ABI, and run several of them in one traced call.

Calls that were really made leave out most old contracts and most Vyper, which are rarely called.
The ABI gives calls that are independent of what the engine recovered: a wrong signature in a
skeleton does not also shape the calls that test it.
"""

from __future__ import annotations

import random
from collections.abc import Iterator, Sequence
from itertools import chain, zip_longest
from typing import Any

from .arguments import LONGEST, Arguments, Value, encode, places, with_changes
from .call_truth import Shape, shape
from .split import strip_trailing_zero_bits

# Sent along with the call. All together stay below the limit of a transaction since Osaka.
_GAS_PER_CALL = 2_400_000
TOTAL_GAS = 16_000_000
MAX_TOGETHER = 6
_WORD = 1 << 256
_SMALL = (0, 1, 2, 3, 10, 18, 100, 10**18)
# Odd, so that a product shows the other factor, and rare in code.
_LENGTHS = (5, 7, 11, 13, 17, 19)
# ERC-165 identifiers, which hardly any function other than `supportsInterface` compares with.
_INTERFACES = (0x01FFC9A7, 0x80AC58CD, 0xD9B67A26, 0x5B5E139F, 0x7965DB0B, 0xFFFFFFFF)


def _word(rng: random.Random, name: str, known: Sequence[int]) -> int:
    if name.startswith("bytes"):
        bits = 8 * int(name[5:])
        value = rng.choice([0, rng.getrandbits(bits), rng.choice(_INTERFACES) % (1 << bits)])
        return value << (256 - bits)
    signed = name.startswith("int")
    bits = int(name.removeprefix("u").removeprefix("int"))
    if signed:
        return rng.choice([*_SMALL[:4], -1, -(1 << (bits - 1)), (1 << (bits - 1)) - 1]) % _WORD
    fitting = [value for value in known if value >> bits == 0]
    values = [value for value in _SMALL if value >> bits == 0]
    if bits == 160:
        values = [0, rng.getrandbits(160)]
    elif bits > 1:
        values.append((1 << bits) - 1)
    # What the contract itself returned leads further than values that it has never seen.
    return rng.choice(fitting if fitting and rng.random() < 0.6 else values)


def _value(rng: random.Random, item: Shape, known: Sequence[int]) -> Value:
    kind, _, detail = item
    if kind == "word":
        return _word(rng, detail, known)
    if kind == "bytes":
        return rng.randbytes(rng.choice([0, 1, 4, 31, 32, 40]))
    if kind == "tuple":
        return [_value(rng, member, known) for member in detail]
    count, item = (detail[1], detail[0]) if kind == "array" else (rng.randrange(4), detail)
    return [_value(rng, item, known) for _ in range(count)]


def make_calls(
    selector: str, inputs: list[dict[str, Any]], known: Sequence[int], seed: str
) -> list[tuple[int, bytes]]:
    """Return `(value, data)` of some calls to a function, always the same ones for a seed.

    `known` are words that mean something to the contract. The last two calls carry data behind the
    arguments, which the code has to ignore, and some ether, which it may have to refuse. If there are
    texts or lists, the first call has one of another length for each, so that a comparison shows whose
    length it is.
    """
    rng = random.Random(seed + selector)
    members = [shape(param) for param in inputs]
    made = [[_value(rng, member, known) for member in members] for _ in range(5 if inputs else 3)]
    datas = [encode(members, values) for values in made]
    datas[-2] += rng.randbytes(rng.choice([20, 32, 68]))
    lengths = [path for path, kind, _ in places(members, made[0]) if kind in LONGEST]
    if lengths:
        telling = dict(zip(lengths, _LENGTHS, strict=False))
        datas.insert(0, encode(members, with_changes(members, made[0], telling)))
    function = bytes.fromhex(selector[2:])
    return [(int(at == len(datas) - 1), function + data) for at, data in enumerate(datas)]


def _unused_bits(name: str) -> range:
    """The bits of a word that are not part of a value of the type."""
    if name.startswith("bytes"):
        return range(256 - 8 * int(name[5:]))
    return range(int(name.removeprefix("u").removeprefix("int")), 256)


def _narrow_words(members: Sequence[Shape], at: int) -> Iterator[tuple[int, range]]:
    """Yield where words with unused bits are, except for those behind an offset."""
    for kind, size, detail in members:
        if size is not None:
            if kind == "word" and (unused := _unused_bits(detail)):
                yield at, unused
            elif kind == "tuple":
                yield from _narrow_words(detail, at)
            elif kind == "array":
                yield from _narrow_words([detail[0]] * detail[1], at)
        at += 32 if size is None else size


def spoil(datas: Sequence[bytes], members: Sequence[Shape], seed: str) -> dict[str, list[bytes]]:
    """Turn the data of good calls into data that no ABI encoder writes.

    `dirty` data has one wrong bit outside the value of an argument, `short` data ends inside the
    arguments. Whether the code refuses, ignores, or uses that depends on its compiler.
    """
    rng = random.Random(seed)
    words = list(_narrow_words(members, 4))
    dirty = []
    for number in range(MAX_TOGETHER if words else 0):
        data = datas[number % len(datas)]
        at, unused = words[number % len(words)]
        word = int.from_bytes(data[at : at + 32], "big") ^ 1 << rng.choice(unused)
        dirty.append(data[:at] + word.to_bytes(32, "big") + data[at + 32 :])
    head = sum(32 if size is None else size for _, size, _ in members)
    short = [data[: 4 + end] for data in datas[:2] for end in (0, head // 2, head - 1) if head]
    return {"dirty": list(dict.fromkeys(dirty)), "short": list(dict.fromkeys(short))}


def widened(item: Shape) -> Shape:
    """Return the same shape for words that hold anything."""
    kind, size, detail = item
    if kind == "word":
        return kind, size, "uint256"
    if kind == "tuple":
        return kind, size, [widened(member) for member in detail]
    if kind == "array":
        return kind, size, (widened(detail[0]), detail[1])
    return kind, size, detail and widened(detail)


def with_unused_bits(
    datas: Sequence[bytes], members: Sequence[Shape], seed: str
) -> list[list[bytes]]:
    """Return good calls with random bits outside of the values of their arguments.

    First each call with such bits in all words that have room for them, also in lists. Then in one word at
    a time, as the code can refuse them in another.
    """
    rng = random.Random(seed)
    wide = [widened(member) for member in members]
    everywhere, alone = [], []
    for at in range(MAX_TOGETHER if datas else 0):
        data = datas[at % len(datas)]
        words = [
            (path, word ^ rng.randrange(1, 1 << len(unused)) << unused.start)
            for path, kind, word in Arguments(members, data).places
            if kind not in LONGEST and (unused := _unused_bits(kind))
        ]
        everywhere.append(Arguments(wide, data).written(dict(words)))
        if len(words) > 1:
            alone.append(Arguments(wide, data).written(dict([words[at % len(words)]])))
    return [found for group in (everywhere, alone) if (found := [d for d in group if d])]


def moved(datas: Sequence[bytes], members: Sequence[Shape]) -> list[bytes]:
    """Return good calls whose texts and lists stand elsewhere, which the ABI allows.

    Each of them stands further behind, in front of all others, where the first one is, or in the head,
    where other arguments are its length and its data. No encoder does that, so code that asks for the
    place can do something else then without anybody noticing.
    """
    calls = [Arguments(members, data) for data in datas]
    stands = calls[0].stands if calls else {}
    behind, front, shared, inside = [], [], [], []
    for number, (path, (_, offset)) in enumerate(stands.items()):
        level = [other for other in stands if other[:-1] == path[:-1]]
        first = min(stands[other][1] for other in level)
        behind.append({path: offset + (32, 5, 64, 33)[number % 4]})
        if offset > first:
            front.append({path: first})
            shared.append(dict.fromkeys((path, *level[:1]), first))
        inside += [{path: 32 * word} for word in range(first // 32)]
    found: dict[bytes, None] = {}
    # Any number can be a length in the head, if it is small.
    small = calls[0].written({at: 1 for at, _, _ in calls[0].places}) if inside else None
    last = [] if small is None else [Arguments(members, small)]
    for offsets in filter(None, chain.from_iterable(zip_longest(behind, front, shared, inside))):
        tried = (call.moved(offsets) for call in (*calls, *last))
        data = next((data for data in tried if data not in (None, *datas)), None)
        if data is not None:
            found[data] = None
            calls.append(calls.pop(0))  # the next one starts with other values
    return list(found)[: 2 * MAX_TOGETHER]


def words_in(outputs: Sequence[bytes]) -> list[int]:
    """The different words, other than zero, in what a contract returned."""
    words = {
        int.from_bytes(data[at : at + 32], "big")
        for data in outputs
        for at in range(0, min(len(data) - 31, 1024), 32)
    }
    return sorted(words - {0})


def is_address(word: int) -> bool:
    """Whether a word looks like an address, not like a number or a text."""
    return 1 << 96 < word < 1 << 160 and strip_trailing_zero_bits(word) >> 64 != 0


def _push(value: int) -> bytes:
    data = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return bytes([0x5F + len(data)]) + data


# What no caller of any contract would send, unlike a selector.
_REWRITE = bytes.fromhex("5ad0ca11") + bytes(27) + b"\x07"


def call_back(account: str, slots: int, at: int) -> bytes:
    """Return code for the offset `at` that lets a `forwarder` at the account rewrite its `slots`.

    If that worked, it does so again and sends one wei, so that the ether of the account changes as
    well. It does nothing without the gas for it, such as behind a `transfer`. In a static call nobody
    can write, and sending ether would even stop the caller. The first word of the memory is used up.
    """
    if not slots:
        return b""
    gas = 5_000 + 26_000 * slots
    ask, given = b"\x7f" + _REWRITE + bytes.fromhex("600052"), bytes.fromhex("73" + account[2:])
    given += _push(gas) + b"\xf1"  # call(gas, account, value, 0, 32, 0, 0)
    first, second = (bytes.fromhex(f"600060006020600060{value:02x}") + given for value in (0, 1))
    enough = _push(4 * gas) + bytes.fromhex("5a11")  # gt(gas(), 4 * gas)
    end = at + len(enough) + 5 + len(ask) + len(first) + 5 + len(second) + 1
    unless = b"\x15\x61" + end.to_bytes(2, "big") + b"\x57"
    return enough + unless + ask + first + unless + second + b"\x50\x5b"


def driver(
    account: str,
    calls: Sequence[tuple[int, bytes]],
    refuses: bool = False,
    rewrites: int = 0,
    *,
    is_static: bool = False,
) -> bytes:
    """Return code that makes the calls to the account one after the other, whatever they do.

    In a call that `is_static`, whatever changes a state fails, and no value can be sent.

    Only the sender of the transaction can start it. If the called code calls back, it stops at once
    like an account without code, or reverts if it `refuses`. Before it stops, it makes a `call_back`
    for as many slots as it `rewrites`.
    """
    if len(calls) > MAX_TOGETHER:
        raise ValueError(f"at most {MAX_TOGETHER} calls fit into one transaction")

    def code(at: int) -> bytes:
        # `if (msg.sender != tx.origin) return;`
        back = b"" if refuses else call_back(account, rewrites, 6)
        found = bytes.fromhex(f"33321460{11 + len(back):02x}57") + back
        found += bytes.fromhex(("60006000fd" if refuses else "0000000000") + "5b")
        for value, data in calls:
            found += _push(len(data)) + b"\x62" + at.to_bytes(3, "big") + b"\x60\x00\x39"
            found += b"\x60\x00\x60\x00" + _push(len(data)) + b"\x60\x00"
            found += b"" if is_static else _push(value)
            found += b"\x73" + bytes.fromhex(account[2:]) + _push(_GAS_PER_CALL)
            found += (b"\xfa" if is_static else b"\xf1") + b"\x50"
            at += len(data)
        return found + b"\x00"

    return code(len(code(0))) + b"".join(data for _, data in calls)


def _rewriter(rewritten: Sequence[tuple[str, str]]) -> bytes:
    """Return code that writes the words into their slots and stops, if a `call_back` asks for it.

    A log shows what was there, as anybody who is called could look.
    """
    if not rewritten:
        return b""
    writes = b""
    for at, (slot, _) in enumerate(rewritten):  # mstore(32 * at, sload(slot))
        writes += b"\x7f" + int(slot, 16).to_bytes(32, "big") + b"\x54"
        writes += b"\x61" + (32 * at).to_bytes(2, "big") + b"\x52"
    writes += b"\x61" + (32 * len(rewritten)).to_bytes(2, "big") + b"\x60\x00\xa0"  # log0
    for slot, word in rewritten:  # sstore(slot, word)
        writes += b"\x7f" + int(word, 16).to_bytes(32, "big")
        writes += b"\x7f" + int(slot, 16).to_bytes(32, "big") + b"\x55"
    # if (calldatasize() == 32 && calldataload(0) == _REWRITE)
    asked = bytes.fromhex("36602014" + "600035" + "7f" + _REWRITE.hex() + "141615")
    end = len(asked) + 4 + len(writes) + 1
    return asked + b"\x61" + end.to_bytes(2, "big") + b"\x57" + writes + b"\x00\x5b"


def forwarder(
    called: str, own: str, code_of: str, others: str, rewritten: Sequence[tuple[str, str]] = ()
) -> bytes:
    """Return code that runs calls of the function `called` with the code of the account `code_of`.

    There the function has the selector `own`. Any other call gets the code of `others`. Everything
    else about the call stays the same, and so does what comes back.

    On a `call_back` it logs the `rewritten` slots and puts the words into them. That is what functions
    which another contract calls back could do, without the need to know one.
    """
    change = int(called, 16) ^ int(own, 16)
    swap = int(code_of, 16) ^ int(others, 16)
    parts = [
        "366000600037",  # calldatacopy(0, 0, calldatasize())
        # chosen := and(eq(selector, called), gt(calldatasize(), 3)), which stays on the stack
        f"60e060020a6000510463{called[2:]}146003361102",
        f"8063{change:08x}0260e060020a0260005118600052",  # selector ^= chosen * change
        f"73{swap:040x}0273{others[2:]}18",  # account := others ^ chosen * swap
        "60006000366000845af4",  # delegatecall(gas(), account, 0, calldatasize(), 0, 0)
        "3d600060003e",  # returndatacopy(0, 0, returndatasize())
    ]
    code = _rewriter(rewritten) + bytes.fromhex("".join(parts))
    return code + bytes.fromhex(f"61{len(code) + 8:04x}573d6000fd5b3d6000f3")
