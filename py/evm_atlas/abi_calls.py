"""Make up calls to verified contracts from their ABI, and run several of them in one traced call.

Calls that were really made leave out most old contracts and most Vyper, which are rarely called.
The ABI gives calls that are independent of what the engine recovered: a wrong signature in a
skeleton does not also shape the calls that test it.
"""

from __future__ import annotations

import random
from collections.abc import Sequence
from typing import Any

from .call_truth import Shape, shape
from .split import strip_trailing_zero_bits

# Sent along with the call. All together stay below the limit of a transaction since Osaka.
_GAS_PER_CALL = 2_400_000
TOTAL_GAS = 16_000_000
MAX_TOGETHER = 6
_WORD = 1 << 256
_SMALL = (0, 1, 2, 3, 10, 18, 100, 10**18)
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


def _encode(rng: random.Random, item: Shape, known: Sequence[int]) -> bytes:
    kind, _, detail = item
    if kind == "word":
        return _word(rng, detail, known).to_bytes(32, "big")
    if kind == "bytes":
        text = rng.randbytes(rng.choice([0, 1, 4, 31, 32, 40]))
        return len(text).to_bytes(32, "big") + text + bytes(-len(text) % 32)
    if kind == "tuple":
        return _sequence(rng, detail, known)
    if kind == "array":
        return _sequence(rng, [detail[0]] * detail[1], known)
    count = rng.randrange(4)
    return count.to_bytes(32, "big") + _sequence(rng, [detail] * count, known)


def _sequence(rng: random.Random, members: Sequence[Shape], known: Sequence[int]) -> bytes:
    offset = sum(32 if member[1] is None else member[1] for member in members)
    head, tail = b"", b""
    for member in members:
        encoded = _encode(rng, member, known)
        if member[1] is None:
            head += (offset + len(tail)).to_bytes(32, "big")
            tail += encoded
        else:
            head += encoded
    return head + tail


def make_calls(
    selector: str, inputs: list[dict[str, Any]], known: Sequence[int], seed: str
) -> list[tuple[int, bytes]]:
    """Return `(value, data)` of some calls to a function, always the same ones for a seed.

    `known` are words that mean something to the contract. The last two calls carry data behind the
    arguments, which the code has to ignore, and some ether, which it may have to refuse.
    """
    rng = random.Random(seed + selector)
    members = [shape(param) for param in inputs]
    count = 5 if inputs else 3
    datas = [bytes.fromhex(selector[2:]) + _sequence(rng, members, known) for _ in range(count)]
    datas[-2] += rng.randbytes(rng.choice([20, 32, 68]))
    return [(int(at == count - 1), data) for at, data in enumerate(datas)]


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


def driver(account: str, calls: Sequence[tuple[int, bytes]]) -> bytes:
    """Return code that makes the calls to the account one after the other, whatever they do.

    Only the sender of the transaction can start it. If the called code calls back, it stops at once
    like an account without code.
    """
    if len(calls) > MAX_TOGETHER:
        raise ValueError(f"at most {MAX_TOGETHER} calls fit into one transaction")

    def code(at: int) -> bytes:
        found = bytes.fromhex("33321460075700" + "5b")  # `if (msg.sender != tx.origin) return;`
        for value, data in calls:
            found += _push(len(data)) + b"\x61" + at.to_bytes(2, "big") + b"\x60\x00\x39"
            found += b"\x60\x00\x60\x00" + _push(len(data)) + b"\x60\x00" + _push(value)
            found += b"\x73" + bytes.fromhex(account[2:]) + _push(_GAS_PER_CALL) + b"\xf1\x50"
            at += len(data)
        return found + b"\x00"

    return code(len(code(0))) + b"".join(data for _, data in calls)
