"""Tell a small number in storage from a flag by what the original code does with a 2.

Slots that nobody has set are filled with ones, which are valid for each type. So a body that reads a
number as a `bool` looks right, as both are 1. With a 2 they differ, but no `bool` ever holds one. What
a skeleton does then only counts if the original code does something else with the 2 than with the 1:
solc cleans a `bool` before it returns, compares, stores, hashes, or logs it, and cannot tell them
apart.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .behavior_truth import Outcome

Place = tuple[str, int]
"""A slot, and a byte of it, counted from the right end."""


def places_of_ones(storage: Mapping[str, str], contracts: Collection[int] = ()) -> list[Place]:
    """Return where a byte of these words is 1, except in the address of one of the contracts.

    Nobody answers at another address, so nothing would be seen behind a call to it.
    """
    found = []
    for slot, word in sorted(storage.items()):
        value = int(word, 16)
        starts = (at for at in range(13) if value >> 8 * at & (1 << 160) - 1 in contracts)
        named = next(starts, 32)
        for at, byte in enumerate(value.to_bytes(32, "little")):
            if byte == 1 and not named <= at < named + 20:
                found.append((slot, at))
    return found


def doubled(storage: Mapping[str, str], places: Iterable[Place]) -> dict[str, str]:
    """Return the words of the slots with a 2 in place of each of these ones."""
    words: dict[str, int] = {}
    for slot, at in places:
        words[slot] = words.get(slot, int(storage[slot], 16)) + (1 << 8 * at)
    return {slot: f"0x{word:064x}" for slot, word in words.items()}


def _changed(changes: Mapping[str, Any], account: str, place: Place | None) -> dict[str, Any]:
    """Return the changes as if there had been a 1 at the place, wherever it still holds the 2."""
    before, after = changes.get(account, ({}, {}))
    stored = after.get("storage", {})
    words = {}
    for slot in before.keys() | stored.keys():
        pair = [int(state.get(slot, "0x0"), 16) for state in (before, stored)]
        if place and place[0] == slot:
            shift = 8 * place[1]
            pair = [word - (1 << shift) if word >> shift & 0xFF == 2 else word for word in pair]
        if pair[0] != pair[1]:
            words[slot] = pair
    rest = {key: value for key, value in after.items() if key != "storage"}
    return {**changes, account: [words, rest]}


def tells_apart(one: Outcome, two: Outcome, account: str, place: Place) -> bool:
    """Whether code did something else with the 2 at this place than with the 1, other than to keep it.

    It says nothing if the code refuses the 2, as it does for an enum with two members.
    """
    return two.succeeded and (
        one._replace(changes=_changed(one.changes, account, None))
        != two._replace(changes=_changed(two.changes, account, place))
    )
