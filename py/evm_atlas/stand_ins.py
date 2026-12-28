"""Put code that answers as wanted in place of the contracts that a function calls.

On the state of the chain, most calls that are made up end in a contract that refuses, or at an address
without code. Then nothing behind the first call runs, and any amount or argument that a body passes
on looks right. A stand-in accepts every call, and what it answers can be steered like storage.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence, Set
from typing import Any, NamedTuple

from .abi_calls import call_back
from .formulas import answered_at
from .steering import ASKED, MAX_CHANGES, other_values, with_value

_WORDS = 8  # more than hardly any function returns; what is too much is ignored
PRESENT, PLAIN = "", "0x"
"""Asked only for its code, and called without a selector, such as to send ether."""
_LAST_PRECOMPILE = 0x1FF
_MAX_SIZE = 1 << 13
# Unlike any revert that a contract would make up on its own.
_REFUSAL = bytes.fromhex("5ad0c0de") + bytes(27) + b"\x07"
_BEHIND = f"61{_MAX_SIZE:04x}"  # all answers in memory
# Reading a slot costs 2,100 gas, and 100 once it has been read in the same transaction (EIP-2929). Each question
# has its slot, so nobody has to write anything to know whether it was asked before.
_IS_ASKED_AGAIN = bytes.fromhex(
    f"366000{_BEHIND}37" + f"36{_BEHIND}20"  # keccak256(msg.data)
    "5a9054505a9003" + "6103e811"  # 1000 > the gas that `sload` takes
)


class Answer(NamedTuple):
    """What a stand-in at the address returns for a selector. Without words, it refuses.

    Nobody stands there if that is so for `PRESENT`: the address has no code then.

    It returns `size` bytes: fewer than the words have, or with zeros behind them.
    """

    address: str
    selector: str
    words: tuple[int, ...] | None
    size: int = 32 * _WORDS

    @property
    def data(self) -> bytes | None:
        if self.words is None:
            return None
        words = b"".join(word.to_bytes(32, "big") for word in self.words)
        return words[: self.size].ljust(self.size, b"\0")


ACCEPT = (1,) * _WORDS  # `true`, and valid for each type of one word
# A `string`, `bytes`, and a list of numbers or addresses: it begins behind this word and has 3 items.
LISTED = (32, 3, *ACCEPT[2:])


def numbers(address: str, selector: str) -> tuple[int, ...]:
    """Return words that differ from each other and from those of most other functions."""
    first = 0x100000 + ((int(address, 16) ^ int(selector or "0", 16)) & 0xFFF) * 16
    return tuple(range(first, first + _WORDS))


def is_contract(address: str) -> bool:
    """Whether code can be put there, as nobody can replace a precompile."""
    return int(address, 16) > _LAST_PRECOMPILE


def otherwise(data: bytes) -> bytes:
    """Return another answer, which is valid for the same types.

    A zero is valid for each type, and a one for most. Texts and lists stay as long as they are.
    """
    words = [int.from_bytes(data[at : at + 32], "big") for at in range(0, len(data) - 31, 32)]
    first = 2 if words[:1] == [32] else 0
    turned = [int(not word) if at >= first else word for at, word in enumerate(words[:_WORDS])]
    changed = b"".join(word.to_bytes(32, "big") for word in turned)
    return changed + data[len(changed) :]


def _answer(data: bytes | None) -> bytes:
    if data is None:
        return b"\x7f" + _REFUSAL + bytes.fromhex("600052" + "60206000fd")
    code = b""
    for at in range(0, len(data), 32):
        word = data[at : at + 32].ljust(32, b"\0")
        if any(word) or not at:  # the `call_back` left something in the first one
            code += b"\x7f" + word + b"\x61" + at.to_bytes(2, "big") + b"\x52"
    return code + b"\x61" + len(data).to_bytes(2, "big") + bytes.fromhex("6000f3")


def stand_in(
    answers: Mapping[str, bytes | None],
    account: str = "",
    rewrites: int = 0,
    *,
    wavers: bool = False,
) -> bytes:
    """Return code that answers by selector, and accepts all calls that are not listed.

    Before it answers, it makes a `call_back` to the account for as many slots as it `rewrites`. If it
    `wavers`, it says something else when it is asked the same again in a transaction.
    """
    if answers.get(PRESENT, b"") is None:
        return b""
    back = call_back(account, rewrites, 0)
    accepts = Answer("", PLAIN, ACCEPT).data
    named = [(selector, data) for selector, data in answers.items() if len(selector) == 10]
    size = len(back) + 1 + 5 + 11 + 11 * len(named) + 4
    starts, blocks = [], []
    for data in (answers.get(PLAIN, accepts), accepts, *(data for _, data in named)):
        starts.append(size)
        block = _answer(data)
        if wavers and data:
            again = size + 1 + len(_IS_ASKED_AGAIN) + 4 + len(block)
            block = _IS_ASKED_AGAIN + bytes.fromhex(f"61{again:04x}57") + block
            block += b"\x5b" + _answer(otherwise(data))
        blocks.append(block)
        size += 1 + len(block)
    code = back + bytes.fromhex(f"6004361061{starts[0]:04x}57")  # `if (msg.data.length < 4)`
    code += bytes.fromhex("60e060020a60003504")  # the selector
    for start, (selector, _) in zip(starts[2:], named, strict=True):
        code += bytes.fromhex(f"8063{selector[2:]}1461{start:04x}57")
    code += bytes.fromhex(f"61{starts[1]:04x}56")
    assert len(code) == starts[0]
    return code + b"".join(b"\x5b" + block for block in blocks)


def _changed(answer: Answer, value: int, new: int) -> Iterator[Answer]:
    """Yield the answer with `new` in place of the `value` in its words, and as what it returns."""
    if answer.words is None or answer.selector == PRESENT:
        return
    words = tuple(next(iter(with_value(w, value, new, None)), w) for w in answer.words)
    if words != answer.words:
        yield answer._replace(words=words)
    if value == answer.size and new <= _MAX_SIZE:
        yield answer._replace(size=new)


def other_answers(
    comparisons: Iterable[Sequence[Any]], answers: Sequence[Answer]
) -> list[tuple[int, tuple[Answer, ...]]]:
    """Return `(rank, answers)`, each of which gives a comparison another answer.

    Like `steering.other_storage`, but for values that came from another contract, and for how much
    it returned. First all that say the same change, because each of several calls to a function can
    name its own contract, and then one of them alone.
    """
    found: dict[tuple[Answer, ...], int] = {}
    places: dict[tuple[int, int], dict[tuple[Answer, ...], None]] = {}
    for pc, name, left, right, time, after, *_ in comparisons:
        if not after & ASKED:
            continue
        together, alone = {}, {}
        for value, new in other_values(name, int(left, 16), int(right, 16)):
            for at, answer in enumerate(answers):
                for change in _changed(answer, value, new):
                    alike = (
                        change._replace(address=a.address) if a[1:] == answer[1:] else a
                        for a in answers
                    )
                    together[tuple(alike)] = None
                    alone[(*answers[:at], change, *answers[at + 1 :])] = None
        places.setdefault((pc, time), {}).update({**together, **alone})
    for changes in places.values():
        for rank, changed in enumerate(changes):
            if changed not in found and len(found) == MAX_CHANGES:
                break
            found[changed] = min(rank, found.get(changed, rank))
    return [(rank, changed) for changed, rank in found.items()]


def nobody_at(addresses: Set[str], answers: Iterable[Answer]) -> tuple[Answer, ...]:
    """Return the answers without code at these addresses, and so without anything else said there."""
    others = (answer for answer in answers if answer.address not in addresses)
    return (*others, *(Answer(address, PRESENT, None) for address in sorted(addresses)))


def failing(answers: Sequence[Answer], caller: str, account: str) -> list[tuple[Answer, ...]]:
    """Return the answers with one kind of question after the other that fails, see `new_answers`.

    First it is refused, then answered with nothing at all, and then nobody stands at the address. A
    high-level call reverts each time, but `address.call` goes on, and to it, the last two look like a
    success. The `caller` of the function can only refuse, and the `account` only looks at its own ether.
    """

    def kind(answer: Answer) -> tuple[str, bool]:
        return answer.selector, answer.address == caller

    asked = [a for a in answers if a.words and a.selector != PRESENT and a.address != account]
    kinds = dict.fromkeys(map(kind, asked))
    others = [one for one in kinds if not one[1]]
    found = []
    for said, failed in ((None,), kinds), (((), 0), others):
        for one in failed:
            # Nothing is left of what was said before, so states that only differed in that are one now.
            changed = {a: Answer(a.address, a.selector, *said) for a in asked if kind(a) == one}
            found.append(tuple(changed.get(answer, answer) for answer in answers))
    for one in others:
        found.append(nobody_at({a.address for a in asked if kind(a) == one}, answers))
    return list(dict.fromkeys(found))


def words_said(asked: Iterable[Sequence[str]], answers: Sequence[Answer]) -> dict[int, int]:
    """Return the words of the answers to what was `asked`, by the numbers that formulas have for them."""
    given = {answer[:2]: answer.words or () for answer in answers}
    return {
        answered_at(question, 32 * at): word
        for question, asked_for in enumerate(asked, 1)
        for at, word in enumerate(given.get(tuple(asked_for), ()))
    }


def saying(
    asked: Sequence[Sequence[str]], answers: Sequence[Answer], words: Mapping[int, int]
) -> tuple[Answer, ...]:
    """Return the answers with other `words`, by the numbers from `words_said`. Those of slots have no effect."""
    questions = {tuple(asked_for): question for question, asked_for in enumerate(asked, 1)}

    def changed(answer: Answer) -> Answer:
        question = questions.get(answer[:2])
        if question is None or answer.words is None:
            return answer
        said = enumerate(answer.words)
        new = (words.get(answered_at(question, 32 * at), word) for at, word in said)
        return answer._replace(words=tuple(new))

    return tuple(map(changed, answers))


def new_answers(
    asked: Iterable[Sequence[str]], answers: Sequence[Answer], caller: str, account: str
) -> list[tuple[Answer, ...]]:
    """Return the answers with those for what was `asked` and has none yet, the best ones first.

    First everything is accepted, then all numbers differ, then all return a text or list, and then one
    kind of call after the other is refused, or has nobody to answer it. Calls with the same selector are of one kind, because each
    of several calls to a function can name its own contract. The `caller` of the function can only
    accept or refuse ether, and the `account` only looks at its own.
    """
    known = {answer[:2] for answer in answers}
    silent = {a.address for a in answers if a.selector == PRESENT and a.words is None}
    new = [(a, selector) for a, selector in asked if (a, selector) not in known and a not in silent]
    if not new:
        return []

    def answered(words: Any) -> tuple[Answer, ...]:
        added = (Answer(address, selector, words(address, selector)) for address, selector in new)
        return (*answers, *added)

    def kind(address: str, selector: str) -> tuple[str, bool]:
        return selector, address == caller

    found = [answered(lambda *_: ACCEPT)]
    if any(len(selector) == 10 for _, selector in new):
        for words in (numbers, lambda *_: LISTED):
            found.append(
                answered(
                    lambda a, s, words=words: (
                        words(a, s) if len(s) == 10 and a != caller else ACCEPT
                    )
                )
            )
    for refused in dict.fromkeys(kind(*one) for one in new if one[0] != account):
        if refused == (PRESENT, False):
            who = {a for a, selector in new if selector == PRESENT and a not in (caller, account)}
            found.append(nobody_at(who, answered(lambda *_: ACCEPT)))
        elif refused != (PRESENT, True):
            found.append(
                answered(lambda a, s, refused=refused: None if kind(a, s) == refused else ACCEPT)
            )
    return found
