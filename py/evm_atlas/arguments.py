"""Read the arguments in calldata as values, change some of them, and write them again."""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from math import inf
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


def _head(members: Sequence[Shape]) -> int:
    return sum(32 if size is None else size for _, size, _ in members)


def encode(
    members: Sequence[Shape],
    values: Sequence[Value],
    offsets: Mapping[Path, int] | None = None,
    path: Path = (),
) -> bytes:
    """Write the values as an ABI encoder does.

    A text or list with one of the `offsets` stands there, maybe behind bytes that belong to nothing.
    The others go in front of it if they fit there. The ABI allows that, and decoders accept it, but no
    encoder does it. If there is something at this offset, the value is not written, and whoever reads
    it finds what is there.
    """
    offsets = offsets or {}
    start = _head(members)
    heads, tail = [b""] * len(members), b""
    parts: list[tuple[int, bytes]] = []
    placed: list[tuple[int, int, bytes]] = []
    for at, (item, value) in enumerate(zip(members, values, strict=True)):
        kind, size, _ = item
        if kind == "word":
            heads[at] = value.to_bytes(32, "big")
            continue
        encoded = len(value).to_bytes(32, "big") if kind in LONGEST else b""
        if kind == "bytes":
            encoded += value + bytes(-len(value) % 32)
        else:
            encoded += encode(_parts(item, len(value)), value, offsets, (*path, at))
        if size is not None:
            heads[at] = encoded
        elif (*path, at) in offsets:
            placed.append((offsets[*path, at], at, encoded))
        else:
            parts.append((at, encoded))
    placed.sort()
    while placed or parts:
        end = start + len(tail)
        if placed and (not parts or placed[0][0] < end + len(parts[0][1])):
            offset, at, encoded = placed.pop(0)
            if offset >= end:
                tail += FILLING[: offset - end] + encoded
        else:
            offset, (at, encoded) = end, parts.pop(0)
            tail += encoded
        heads[at] = offset.to_bytes(32, "big")
    return b"".join(heads) + tail


class _Reader:
    """Reads values. If it `follows` offsets, they may stand anywhere in the data."""

    def __init__(self, data: bytes, *, follows: bool = False) -> None:
        self.data, self.follows = data, follows
        self.left = 4 * len(data)  # bytes, as values can share them
        self.stands: dict[Path, tuple[int, int]] = {}
        """From where the offset of each text and list counts, and the offset."""
        self.offsets: dict[Path, int] = {}
        """Those of them that `encode` needs to write the same."""
        self.pointers: dict[Path, int] = {}
        """Where in the data the offset of each text and list is."""
        self.counts: dict[Path, int] = {}
        """Where its length is."""

    def _take(self, at: int, size: int) -> bytes:
        self.left -= size
        if self.left < 0:
            raise ValueError("more values than data")
        return self.data[at : at + size]

    def _number(self, at: int) -> int:
        return int.from_bytes(self._take(at, 32).ljust(32, b"\0"), "big")

    def read(
        self, members: Sequence[Shape], start: int, path: Path = ()
    ) -> tuple[list[Value], int]:
        """Return the values, and where the last of them ends."""
        at, end = start, start + _head(members)
        if end > len(self.data):
            raise ValueError("the data ends too early")
        values: list[Value] = []
        placed: list[tuple[int, int, int]] = []
        for number, item in enumerate(members):
            kind, size, _ = item
            here = at
            at += 32 if size is None else size
            if kind == "word":
                values.append(self._number(here))
                continue
            if size is None:
                self.pointers[*path, number] = here
                here = start + self._number(here)
                if here != end and not self.follows:
                    raise ValueError("another place than an encoder chooses")
                self.stands[*path, number] = start, here - start
            first, count = here, 0
            if kind in LONGEST:
                self.counts[*path, number] = here
                count, here = self._number(here), here + 32
                if count > len(self.data) - here:
                    raise ValueError("the data ends too early")
            if kind == "bytes":
                value, after = self._take(here, count), here + count + -count % 32
            else:
                value, after = self.read(_parts(item, count), here, (*path, number))
            values.append(value)
            if size is None:
                placed.append((first, number, after))
                end = max(end, after)
        self._note(sorted(placed), start, start + _head(members), path)
        return values, end

    def _note(self, placed: list[tuple[int, int, int]], start: int, end: int, path: Path) -> None:
        """Note the offsets on one level, except for those that `encode` chooses by itself."""
        ends = [end]
        for _, _, after in placed:
            ends.append(max(ends[-1], after))
        follower, limit = inf, inf  # the next one that is not noted, and the first that is
        for (first, number, after), free in reversed(list(zip(placed, ends, strict=False))):
            if first == free and number < follower and after <= limit:
                follower = number
            else:
                self.offsets[*path, number] = first - start
                limit = min(limit, first)


def decode(members: Sequence[Shape], data: bytes, start: int = 0) -> tuple[list[Value], int]:
    """Return the values that `encode` wrote there, and where they end. Anything else is refused.

    So every byte belongs to one value, and there is no more to read than the data is long.
    """
    return _Reader(data).read(members, start)


def _values_in(members: Sequence[Shape], data: bytes) -> list[Value] | None:
    """Return the arguments in this calldata, wherever they stand, if all of them are there."""
    try:
        return _Reader(data, follows=True).read(members, 4)[0]
    except ValueError:
        return None


def is_plain(members: Sequence[Shape], data: bytes) -> bool:
    """Whether an ABI encoder wrote the arguments in this calldata."""
    try:
        decode(members, data, 4)
    except ValueError:
        return False
    return True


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
        reader = _Reader(data, follows=True)
        self.values, end = reader.read(members, 4)
        self.stands, self._offsets = reader.stands, reader.offsets
        self._pointers, self._counts = reader.pointers, reader.counts
        if self._offsets and data[4:end] != encode(members, self.values, self._offsets):
            raise ValueError("bytes that belong to no value")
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
        values = with_changes(self.members, self.values, changes)
        start = self.data[:4] + encode(self.members, values, self._offsets)
        if self._offsets and _values_in(self.members, start) != values:
            start = self.data[:4] + encode(self.members, values)  # too long for that place
        if size is None:
            return start + self.behind
        missing = size - len(start)
        if not 1 < missing <= LONGEST["bytes"]:
            return None
        return start + (self.behind + FILLING)[:missing]

    def moved(self, offsets: Mapping[Path, int]) -> bytes | None:
        """Return the calldata with texts and lists at other offsets, or None if it is not valid.

        Valid means that every decoder can read it: all values are in the data and fit their types. One
        that stands where something else is, such as in the head, takes its value from there.
        """
        if not all(0 <= offset <= LONGEST["bytes"] for offset in offsets.values()):
            return None
        wanted = {**self._offsets, **offsets}
        data = self.data[:4] + encode(self.members, self.values, wanted) + self.behind
        return data if self._is_valid(data) else None

    def _is_valid(self, data: bytes) -> bool:
        found = _values_in(self.members, data)
        if found is None:
            return False
        words = [place for place in places(self.members, found) if place[1] not in LONGEST]
        return all(in_range(word, kind) for _, kind, word in words)

    def with_word(self, at: int, word: int) -> Iterator[bytes]:
        """Yield valid calldata with this word at a place in it, which need not be that of an argument.

        If an offset or a length is there, its text or list goes to the new place, or gets this length.
        Then the bytes are what they should be if nothing else is there.
        """
        if not 4 <= at <= LONGEST["bytes"]:
            return

        def overwritten(data: bytes) -> bytes:
            return data[:at].ljust(at, b"\0") + word.to_bytes(32, "big") + data[at + 32 :]

        plain = overwritten(self.data)

        def changed(where: Mapping[Path, int]) -> dict[Path, int]:
            """Return the new numbers in the words that the bytes touch."""
            near = {path: place for path, place in where.items() if abs(place - at) < 32}
            read = {path: plain[place : place + 32] for path, place in near.items()}
            return {path: int.from_bytes(new.ljust(32, b"\0"), "big") for path, new in read.items()}

        moved = self.moved(offsets) if (offsets := changed(self._pointers)) else None
        longer = self.written(lengths) if (lengths := changed(self._counts)) else None
        for data in (moved, longer, self.data):
            if data is not None and self._is_valid(made := overwritten(data)):
                yield made

    def emptied(self) -> bytes | None:
        """Return the calldata with all texts and lists empty, or None if there are none."""
        return self.written(dict.fromkeys(self._counts, 0))

    def resized(self, size: int) -> Iterator[bytes]:
        """Yield valid calldata of this size. Its texts and lists are empty if they leave no room."""
        if not 4 <= size <= LONGEST["bytes"]:
            return
        for data in (self.data, self.emptied()):
            made = b"" if data is None else (data + FILLING)[:size]
            if made and self._is_valid(made):
                yield made
