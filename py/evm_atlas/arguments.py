"""Read the arguments in calldata as values, change some of them, and write them again."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from .call_truth import Shape, in_range

Value = Any
"""A word is a number, a text is `bytes`, and whatever holds other values is a list of them."""
Path = tuple[int, ...]
"""Where a value is: the number of the argument, of the member in it, and so on."""
LONGEST = {"bytes": 1 << 15, "list": 256}
"""The kinds of values with a length, and the longest that are made up. Loops take gas for each item."""
# Any byte tells where it is, and none is zero.
FILLING = bytes(at % 251 + 1 for at in range(LONGEST["bytes"]))


def _parts(item: Shape, count: int) -> list[Shape]:
    """Return what a value that holds `count` others consists of."""
    kind, _, detail = item
    if kind == "tuple":
        return detail
    return [detail[0]] * detail[1] if kind == "array" else [detail] * count


def encode(members: Sequence[Shape], values: Sequence[Value]) -> bytes:
    """Write the values as an ABI encoder does."""
    offset = sum(32 if size is None else size for _, size, _ in members)
    head, tail = b"", b""
    for item, value in zip(members, values, strict=True):
        kind, size, _ = item
        if kind == "word":
            head += value.to_bytes(32, "big")
            continue
        encoded = len(value).to_bytes(32, "big") if kind in LONGEST else b""
        if kind == "bytes":
            encoded += value + bytes(-len(value) % 32)
        else:
            encoded += encode(_parts(item, len(value)), value)
        if size is None:
            head += (offset + len(tail)).to_bytes(32, "big")
            tail += encoded
        else:
            head += encoded
    return head + tail


def decode(members: Sequence[Shape], data: bytes, start: int = 0) -> tuple[list[Value], int]:
    """Return the values that `encode` wrote there, and where they end. Anything else is refused.

    So every byte belongs to one value, and there is no more to read than the data is long.
    """

    def number(at: int) -> int:
        return int.from_bytes(data[at : at + 32].ljust(32, b"\0"), "big")

    at, end = start, start + sum(32 if size is None else size for _, size, _ in members)
    if end > len(data):
        raise ValueError("the data ends too early")
    values: list[Value] = []
    for item in members:
        kind, size, _ = item
        here = at
        at += 32 if size is None else size
        if kind == "word":
            values.append(number(here))
            continue
        if size is None:
            if number(here) != end - start:
                raise ValueError("another place than an encoder chooses")
            here = end
        count = 0
        if kind in LONGEST:
            count, here = number(here), here + 32
            if count > len(data) - here:
                raise ValueError("the data ends too early")
        if kind == "bytes":
            value, after = data[here : here + count], here + count + -count % 32
        else:
            value, after = decode(_parts(item, count), data, here)
        values.append(value)
        end = end if size is not None else after
    return values, end


def places(
    members: Sequence[Shape], values: Sequence[Value], path: Path = ()
) -> list[tuple[Path, str, int]]:
    """Return `(path, type, word)` of each word, and `(path, kind, length)` of each text and list."""
    found: list[tuple[Path, str, int]] = []
    for at, (item, value) in enumerate(zip(members, values, strict=True)):
        kind, _, detail = item
        here = (*path, at)
        if kind == "word":
            found.append((here, detail, value))
            continue
        if kind in LONGEST:
            found.append((here, kind, len(value)))
        if kind != "bytes":
            found += places(_parts(item, len(value)), value, here)
    return found


def _plain(item: Shape) -> Value:
    """Return a value that is valid for the type, and not empty where a type has only one length."""
    kind, _, detail = item
    if kind == "word":
        if detail.startswith("bytes"):
            return 1 << 256 - 8 * int(detail[5:])
        return int("11" * 20, 16) if detail == "uint160" else 1
    if kind == "bytes":
        return b""
    return [] if kind == "list" else [_plain(part) for part in _parts(item, 0)]


def with_changes(
    members: Sequence[Shape], values: Sequence[Value], changes: Mapping[Path, int], path: Path = ()
) -> list[Value]:
    """Return the values with other words, and with texts and lists of other lengths."""
    changed: list[Value] = []
    for at, (item, value) in enumerate(zip(members, values, strict=True)):
        kind, _, detail = item
        here = (*path, at)
        new = changes.get(here)
        if kind == "word":
            changed.append(value if new is None else new)
        elif kind == "bytes":
            changed.append(value if new is None else value[:new] + FILLING[len(value) : new])
        else:
            if new is not None:
                again = value or [_plain(detail)]
                value = [again[number % len(again)] for number in range(new)]
            changed.append(with_changes(_parts(item, len(value)), value, changes, here))
    return changed


class Arguments:
    """Calldata whose arguments `encode` wrote, as values and what follows them."""

    def __init__(self, members: Sequence[Shape], data: bytes) -> None:
        self.members, self.data = members, data
        self.values, end = decode(members, data, 4)
        self.places = places(members, self.values)
        self.behind = data[end:]
        self._kinds = {path: kind for path, kind, _ in self.places}

    def fits(self, path: Path, new: int) -> bool:
        kind = self._kinds[path]
        if kind in LONGEST:
            return new <= LONGEST[kind]
        return 0 <= new < 1 << 256 and in_range(new, kind)

    def written(self, changes: Mapping[Path, int], size: int | None = None) -> bytes | None:
        """Return the calldata with those changes that `fits`, or None if there are none.

        With a `size` it is as long as that, but never ends within the arguments: compilers do not
        agree on what to do then. A size next to that of the arguments is one that decoders check, and
        says nothing new.
        """
        changes = {path: new for path, new in changes.items() if self.fits(path, new)}
        if not changes and size is None:
            return None
        start = self.data[:4] + encode(
            self.members, with_changes(self.members, self.values, changes)
        )
        if size is None:
            return start + self.behind
        missing = size - len(start)
        if not 1 < missing <= LONGEST["bytes"]:
            return None
        return start + (self.behind + FILLING)[:missing]
