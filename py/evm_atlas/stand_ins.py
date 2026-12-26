"""Put code that answers as wanted in place of the contracts that a function calls.

On the state of the chain, most calls that are made up end in a contract that refuses, or at an address
without code. Then nothing behind the first call runs, and any amount or argument that a body passes
on looks right. A stand-in accepts every call, and what it answers can be steered like storage.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any, NamedTuple

from .abi_calls import call_back
from .steering import MAX_CHANGES, other_values, with_value

_WORDS = 8  # more than hardly any function returns; what is too much is ignored
PRESENT, PLAIN = "", "0x"
"""Asked only for its code, and called without a selector, such as to send ether."""
_LAST_PRECOMPILE = 0x1FF
# Unlike any revert that a contract would make up on its own.
_REFUSAL = bytes.fromhex("5ad0c0de") + bytes(27) + b"\x07"


class Answer(NamedTuple):
    """What a stand-in at the address returns for a selector. Without words, it refuses.

    Nobody stands there if that is so for `PRESENT`: the address has no code then.
    """

    address: str
    selector: str
    words: tuple[int, ...] | None


ACCEPT = (1,) * _WORDS  # `true`, and valid for each type of one word


def numbers(address: str, selector: str) -> tuple[int, ...]:
    """Return words that differ from each other and from those of most other functions."""
    first = 0x100000 + ((int(address, 16) ^ int(selector or "0", 16)) & 0xFFF) * 16
    return tuple(range(first, first + _WORDS))


def is_contract(address: str) -> bool:
    """Whether code can be put there, as nobody can replace a precompile."""
    return int(address, 16) > _LAST_PRECOMPILE


def _answer(words: Sequence[int] | None) -> bytes:
    if words is None:
        return b"\x7f" + _REFUSAL + bytes.fromhex("600052" + "60206000fd")
    code = b"".join(
        b"\x7f" + word.to_bytes(32, "big") + b"\x61" + (32 * at).to_bytes(2, "big") + b"\x52"
        for at, word in enumerate(words)
    )
    return code + b"\x61" + (32 * len(words)).to_bytes(2, "big") + bytes.fromhex("6000f3")


def stand_in(
    answers: Mapping[str, Sequence[int] | None], account: str = "", rewrites: int = 0
) -> bytes:
    """Return code that answers by selector, and accepts all calls that are not listed.

    Before it answers, it makes a `call_back` to the account for as many slots as it `rewrites`.
    """
    if answers.get(PRESENT, ACCEPT) is None:
        return b""
    back = call_back(account, rewrites, 0)
    named = [(selector, words) for selector, words in answers.items() if len(selector) == 10]
    blocks = [answers.get(PLAIN, ACCEPT), ACCEPT, *(words for _, words in named)]
    size = len(back) + 1 + 5 + 11 + 11 * len(named) + 4
    starts = []
    for words in blocks:
        starts.append(size)
        size += 1 + len(_answer(words))
    code = back + bytes.fromhex(f"6004361061{starts[0]:04x}57")  # `if (msg.data.length < 4)`
    code += bytes.fromhex("60e060020a60003504")  # the selector
    for start, (selector, _) in zip(starts[2:], named, strict=True):
        code += bytes.fromhex(f"8063{selector[2:]}1461{start:04x}57")
    code += bytes.fromhex(f"61{starts[1]:04x}56")
    assert len(code) == starts[0]
    return code + b"".join(b"\x5b" + _answer(words) for words in blocks)


def other_answers(
    comparisons: Iterable[Sequence[Any]], answers: Sequence[Answer]
) -> list[tuple[int, tuple[Answer, ...]]]:
    """Return `(rank, answers)`, each of which gives a comparison another answer.

    Like `steering.other_storage`, but for values that came from another contract.
    """
    found: dict[tuple[Answer, ...], int] = {}
    places: dict[tuple[int, int], dict[tuple[Answer, ...], None]] = {}
    for pc, name, left, right, time, *_ in comparisons:
        for at, answer in enumerate(answers):
            for value, new in other_values(name, int(left, 16), int(right, 16)):
                words = tuple(
                    next(iter(with_value(word, value, new, None)), word)
                    for word in answer.words or ()
                )
                if words != (answer.words or ()):
                    changed = (*answers[:at], answer._replace(words=words), *answers[at + 1 :])
                    places.setdefault((pc, time), {})[changed] = None
    for changes in places.values():
        for rank, changed in enumerate(changes):
            if changed not in found and len(found) == MAX_CHANGES:
                break
            found[changed] = min(rank, found.get(changed, rank))
    return [(rank, changed) for changed, rank in found.items()]


def new_answers(
    asked: Iterable[Sequence[str]], answers: Sequence[Answer], caller: str, account: str
) -> list[tuple[Answer, ...]]:
    """Return the answers with those for what was `asked` and has none yet, the best ones first.

    First everything is accepted, then all numbers differ, and then one kind of call after the other
    is refused, or has nobody to answer it. Calls with the same selector are of one kind, because each
    of several calls to a function can name its own contract. The `caller` of the function can only
    accept or refuse ether, and the `account` only looks at its own.
    """
    known = {answer[:2] for answer in answers}
    new = [(address, selector) for address, selector in asked if (address, selector) not in known]
    if not new:
        return []

    def answered(words: Any) -> tuple[Answer, ...]:
        added = (Answer(address, selector, words(address, selector)) for address, selector in new)
        return (*answers, *added)

    def kind(address: str, selector: str) -> tuple[str, bool]:
        return selector, address == caller

    found = [answered(lambda *_: ACCEPT)]
    if any(len(selector) == 10 for _, selector in new):
        found.append(
            answered(lambda a, s: numbers(a, s) if len(s) == 10 and a != caller else ACCEPT)
        )
    for refused in dict.fromkeys(kind(*one) for one in new if one[0] != account):
        if refused != (PRESENT, True):
            found.append(
                answered(lambda a, s, refused=refused: None if kind(a, s) == refused else ACCEPT)
            )
    return found
