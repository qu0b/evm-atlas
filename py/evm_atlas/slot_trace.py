"""Recover from an execution which storage variables a contract used, whatever compiled it.

A compiler's `storageLayout` says the same, but only solc from 0.5.13 on prints one. An execution
shows the slot of every access and the preimage of every hash, and following the preimages back
leads to the slot number in the source: `keccak(key . 5)` is a mapping at slot 5, and `keccak(3) + 7`
an element of an array at slot 3.
"""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterable
from functools import lru_cache
from typing import Any

from .rpc import (
    EIP1822_PROXIABLE_SLOT,
    EIP1967_ADMIN_SLOT,
    EIP1967_BEACON_SLOT,
    EIP1967_IMPL_SLOT,
    ZEPPELINOS_IMPL_SLOT,
)
from .split import instructions, keccak_hex, strip_cbor_metadata

# Struct members and array elements lie this close behind the hash that locates them.
_MAX_OFFSET = 1 << 64
_MAX_NESTING = 16
# A struct at a constant such as an ERC-7201 base has its members right behind it. The ERC clears the
# low byte of a base to keep this many slots free.
_NAMESPACE_SIZE = 256
# `fold_precomputed` hashes each slot with every constant, so of the small ones it tries only these.
_MAX_FOLDED_SLOT = 1024
_CODECOPY = 0x39
Place = tuple[str, int]
"""A variable: `mappings` or `values`, and its slot."""
_PROXY_SLOTS = {
    int(slot, 16)
    for slot in (
        EIP1822_PROXIABLE_SLOT,
        EIP1967_ADMIN_SLOT,
        EIP1967_BEACON_SLOT,
        EIP1967_IMPL_SLOT,
        ZEPPELINOS_IMPL_SLOT,
    )
}

# Per call frame, in the order in which `callTracer` lists them: slots read and written, preimages
# hashed, and whether transient storage was read or written. `at` has for each instruction the small slots
# that it accessed.
TRACER = """{
  all: [], open: [],
  push: function() {
    var f = {r: {}, w: {}, h: {}, at: {}, tr: false, tw: false};
    this.all.push(f); this.open.push(f);
    return f;
  },
  enter: function(call) { if (!this.all.length) this.push(); this.push(); },
  exit: function(res) { this.open.pop(); },
  step: function(log, db) {
    var op = log.op.toNumber();
    if (op != 0x20 && op != 0x54 && op != 0x55 && op != 0x5c && op != 0x5d) return;
    var f = this.all.length ? this.open[this.open.length - 1] : this.push();
    if (op == 0x54 || op == 0x55) {
      var slot = log.stack.peek(0).toString(16), pc = log.getPC();
      (op == 0x54 ? f.r : f.w)[slot] = 1;
      if (slot.length < 5) (f.at[pc] = f.at[pc] || {})[slot] = 1;
    }
    else if (op == 0x5c) f.tr = true;
    else if (op == 0x5d) f.tw = true;
    else {
      var at = log.stack.peek(0).valueOf(), size = log.stack.peek(1).valueOf();
      if (size >= 32 && size <= 160 && at + size <= log.memory.length())
        f.h[toHex(log.memory.slice(at, at + size))] = 1;
    }
  },
  fault: function(log, db) {},
  result: function(ctx, db) {
    if (!this.all.length) this.push();
    return this.all.map(function(f) {
      return {read: Object.keys(f.r), written: Object.keys(f.w), hashed: Object.keys(f.h),
              at: Object.keys(f.at).map(function(pc) { return [+pc, Object.keys(f.at[pc])]; }),
              tload: f.tr, tstore: f.tw};
    });
  }
}"""


@lru_cache(maxsize=1024)
def _literals(code: bytes) -> set[int]:
    """Constants a slot can come from. Zero has many encodings, such as PUSH0."""
    body = strip_cbor_metadata(code)
    return {0} | {int.from_bytes(immediate, "big") for _, immediate in instructions(body)}


def _is_vyper(code: bytes) -> bool | None:
    """None if the metadata does not tell."""
    if b"evyper\x83" in code:
        return True
    return False if b"solcC\x00" in code or b"bzzr" in code else None


def is_library(code: bytes) -> bool:
    """Whether this is a library of solc >= 0.4.20: it starts with a check of its own address.

    Those built with via-IR do that elsewhere and are not recognized.
    """
    return code[:1] == b"\x73" and code[21:23] == b"\x30\x14"


def can_declare(slot: int, code: bytes) -> bool:
    """False for a library's small slots. It has no variables, and reads those of its callers.

    `used_variables` drops slots that are passed, but not the members of a struct at a passed slot.
    A library can still place a struct at a large constant itself.
    """
    return slot >= _MAX_OFFSET or not is_library(code)


def is_constant(slot: int, code: bytes) -> bool:
    """Whether the code contains `slot`; a large one can also be in a data section."""
    return slot in _literals(code) or (slot >= _MAX_OFFSET and slot.to_bytes(32, "big") in code)


@lru_cache(maxsize=4096)
def _is_named(slot: int, code: bytes) -> bool:
    """Whether the code determines `slot`: as a constant, or as a member of a struct at a large one."""
    if is_constant(slot, code):
        return True
    if slot < _MAX_OFFSET:
        return False
    return any(is_constant(slot - offset, code) for offset in range(1, _NAMESPACE_SIZE))


def _is_text(word: bytes) -> bool:
    return all(0x20 <= byte < 0x7F for byte in word)


def _kind_of(preimage: bytes) -> str:
    """An array starts at the hash of its slot alone, and a mapping hashes a key as well."""
    return "values" if len(preimage) == 32 else "mappings"


class SlotResolver:
    """Attributes the slots that one call frame accessed to variables of the code it ran."""

    def __init__(self, code: bytes, preimages: Iterable[bytes]) -> None:
        self._code, self._vyper = code, _is_vyper(code)
        self._preimages = {int(keccak_hex(raw), 16): raw for raw in preimages}
        self._hashes = sorted(self._preimages)

    def _origin(self, slot: int) -> bytes | None:
        """Preimage of the hash that `slot` is, or is a small offset from."""
        at = bisect_right(self._hashes, slot) - 1
        if at < 0 or slot - self._hashes[at] >= _MAX_OFFSET:
            return None
        return self._preimages[self._hashes[at]]

    def _words(self, raw: bytes) -> list[int]:
        """The words of a preimage that can be the slot of a mapping or array."""
        words = [raw[:32], raw[-32:]]
        if len(raw) != 64:
            words = words[1:]  # solc does not pad `string` and `bytes` keys
        elif self._vyper is not None:
            words = words[:1] if self._vyper else words[1:]
        # A word of text such as "org.example.storage.position" is a key or part of a name, not a slot.
        return [int.from_bytes(word, "big") for word in words if not _is_text(word)]

    def _mapping_slot(self, raw: bytes) -> int | None:
        """The slot word of a mapping hash: solc hashes `key . slot`, Vyper `slot . key`."""
        slots = self._words(raw)
        if len(raw) == 64:
            slots = [
                slot
                for slot in slots
                if slot < _MAX_OFFSET or self._origin(slot) or _is_named(slot, self._code)
            ]
        return slots[0] if len(slots) == 1 else None

    def places(self, slot: int) -> set[Place]:
        """Return the variables that `slot` can belong to, each as its kind and its slot.

        Unlike `resolve`, this gives both words of a hash if nothing tells which of them is the slot, and it
        does not ask for a constant: a slot can also be computed, such as `9 << 128`.
        """
        found, pending = set(), {("values", slot)}
        for _ in range(_MAX_NESTING):
            found |= pending
            hashed = {raw for _, place in pending if (raw := self._origin(place))}
            pending = {(_kind_of(raw), word) for raw in hashed for word in self._words(raw)}
        named = {(k, p) for k, p in found if p < _MAX_OFFSET or _is_named(p, self._code)}
        if named and self._vyper is None:
            return (
                named  # one of two words is a key then, and there can be as many as there are users
            )
        return named | {(k, p) for k, p in found if not self._origin(p)} or {("values", slot)}

    def resolve(self, slot: int) -> tuple[str, int] | None:
        """Return the kind and slot of the variable, or None if the code does not determine it."""
        kind = "values"
        for _ in range(_MAX_NESTING):
            raw = self._origin(slot)
            if raw is None:
                # Anything else was computed, or passed in.
                return (kind, slot) if _is_named(slot, self._code) else None
            is_array = len(raw) == 32
            base = int.from_bytes(raw, "big") if is_array else self._mapping_slot(raw)
            if base is None:
                return None
            kind, slot = "values" if is_array else "mappings", base
        return None


def used_variables(trace: dict[str, Any], code: bytes, calldata: str) -> dict[str, set[int]]:
    """Slots of the variables that one frame of a `TRACER` result accessed, by kind.

    A slot that is also a word of the calldata is dropped: an external library is passed the slots
    of its caller's variables, and only the caller declares those.

    A hashed word is not called an array. Whoever reads an element reads the length as well, and that
    is at the slot itself. Without it, the word can be the slot of a mapping whose key was an empty
    text, or a key and a number that assembly packed into one word.
    """
    resolver = SlotResolver(code, (bytes.fromhex(raw[2:]) for raw in trace["hashed"]))
    words = {calldata[at : at + 64] for at in range(10, len(calldata), 64)}
    found: dict[str, set[int]] = {"mappings": set(), "values": set()}
    for slot in {int(s, 16) for s in (*trace["read"], *trace["written"])}:
        variable = resolver.resolve(slot)
        if variable is None or f"{variable[1]:064x}" in words:
            continue
        kind, base = variable
        if kind == "mappings" or base == slot:
            found[kind].add(base)
    return found


def stored_places(trace: dict[str, Any], code: bytes) -> set[frozenset[Place]]:
    """For each slot that one frame of a `TRACER` result stored to, the variables it can belong to."""
    resolver = SlotResolver(code, (bytes.fromhex(raw[2:]) for raw in trace["hashed"]))
    return {frozenset(resolver.places(int(slot, 16))) for slot in trace["written"]}


def only_computed(places: Iterable[Iterable[int]]) -> set[int]:
    """Return the slots that say nothing about variables, given those that each instruction accessed.

    `list[i]` with a fixed-size array at slot 2 reads slot 5 for `i = 3`, and 5 is a constant in most code. The
    same instruction reads slot 2 for another `i`. So of several slots only the lowest counts, unless another
    instruction accesses one of the others alone.
    """
    accessed = [set(slots) for slots in places if slots]
    return set().union(*accessed) - {min(slots) for slots in accessed}


def _constants(code: bytes) -> set[int]:
    """Constants that the compiler can have hashed: those that the code pushes, and words that it copies from itself.

    solc moves a long constant that is used often behind the code. It pushes the offset right before the target.
    """
    ops = list(instructions(code))
    offsets = {
        int.from_bytes(pushed, "big")
        for (_, pushed), (op, _) in zip(ops, ops[2:], strict=False)
        if pushed and op == _CODECOPY
    }
    copied = (code[at : at + 32] for at in offsets if at + 32 <= len(code))
    return _literals(code) | {int.from_bytes(word, "big") for word in copied}


def _constant_bases(code: bytes) -> set[int]:
    """Constants that can be the slot of a mapping or array whose hash the compiler evaluated."""
    # Not every copy looks like solc's. The offset is pushed, but so are other numbers.
    data = (code[at : at + 32] for at in _literals(code) if at + 32 <= len(code))
    # Of ERC-7201 bases, the low byte is zero.
    moved = {int.from_bytes(word, "big") for word in data if word[-1] == 0}
    return {base for base in _constants(code) | moved if base < _MAX_FOLDED_SLOT or base >> 192}


def _evaluated(code: bytes, lengths: Iterable[int]) -> SlotResolver:
    """Resolve the hashes that the compiler can have evaluated: of a constant, or of two."""
    keys = [key.to_bytes(32, "big") for key in _constants(code)]
    slots = [slot.to_bytes(32, "big") for slot in _constant_bases(code)]
    # Whoever reads an element of an array mostly reads its length too, which is at the array's slot.
    lengths = [slot.to_bytes(32, "big") for slot in lengths]
    return SlotResolver(code, [*slots, *lengths, *(k + slot for slot in slots for k in keys)])


def fold_precomputed(found: dict[str, set[int]], code: bytes) -> dict[str, set[int]]:
    """Attribute slots whose hash the compiler evaluated to the variable they belong to.

    solc's optimizer turns `keccak(key . slot)` with a constant key into a constant, such as the
    0xad3228b6.. of `m[0]` for a mapping `m` at slot 0. No execution shows that hash, but hashing
    pairs of constants from the code reproduces it.
    """
    hashes = {
        slot for slots in found.values() for slot in slots - _PROXY_SLOTS if slot >= _MAX_OFFSET
    }
    if not hashes:
        return found
    resolver = _evaluated(code, found["values"])
    folded: dict[str, set[int]] = {kind: set() for kind in found}
    for kind, used in found.items():
        for slot in used:
            variable = resolver.resolve(slot) if slot in hashes else (kind, slot)
            if variable:
                # Unresolved slots keep the kind the execution showed.
                folded[variable[0] if variable[1] != slot else kind].add(variable[1])
    return folded


def fold_places(
    stored: Iterable[frozenset[Place]], lengths: Iterable[int], code: bytes
) -> set[frozenset[Place]]:
    """The same for `stored_places`: a constant there can be a hash that the compiler evaluated."""
    known, large = set(), set()
    for places in stored:
        slots = {slot for _, slot in places}
        is_large = min(slots) >= _MAX_OFFSET and not slots & _PROXY_SLOTS
        (large if is_large else known).add(places)
    if not large:
        return known
    resolver = _evaluated(code, lengths)
    return known | {places.union(*(resolver.places(s) for _, s in places)) for places in large}
