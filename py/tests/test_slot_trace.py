"""Offline tests for deriving variables from the slots and hashes of an execution."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from evm_atlas.slot_trace import (
    TRACER,
    can_declare,
    fold_precomputed,
    is_library,
    only_computed,
    stored_places,
    used_variables,
)
from evm_atlas.split import keccak_hex

SOLC = b"\x64solc\x43\x00\x08\x1c\x00\x33"
VYPER = b"\x65vyper\x83\x00\x03\x0a\x00\x33"
KEY = 0xABCDEF << 200
NAMESPACE = 0x52C63247E1F47DB19D5CE0460030C497F067CA4CEBF71BA98EEADABE20BACE00


def word(value: int) -> bytes:
    return value.to_bytes(32, "big")


def keccak(*parts: bytes) -> int:
    return int(keccak_hex(b"".join(parts)), 16)


def push(*values: int) -> bytes:
    return b"".join(b"\x7f" + word(v) for v in values)


def used(code, slots, preimages=(), calldata="0x11223344"):
    trace = {
        "read": [f"{slot:x}" for slot in slots],
        "written": [],
        "hashed": ["0x" + raw.hex() for raw in preimages],
    }
    found = used_variables(trace, code, calldata)
    return {(kind, slot) for kind, slots in found.items() for slot in slots}


def test_plain_slots_must_be_constants_of_the_code():
    code = push(5) + SOLC
    assert used(code, [5, 0]) == {("values", 5), ("values", 0)}
    assert used(code, [6]) == set()
    # Data sections hold full words only, so a small number there proves nothing.
    assert used(code + b"\xfe" + word(NAMESPACE) + word(6), [NAMESPACE, 6]) == {
        ("values", NAMESPACE)
    }


def test_an_element_of_an_array_is_no_variable_of_its_own():
    assert only_computed([{2}, {2, 3, 5}]) == {3, 5}, "`list[i]` with different indexes, or a loop"
    assert only_computed([{2, 3, 5}, {5}]) == {3}, "something else accesses slot 5 alone"
    assert only_computed([{2}, {3}, {5}]) == only_computed([]) == only_computed([set()]) == set()


def test_a_hashed_word_alone_is_no_array():
    """A mapping whose key is an empty text hashes only its slot, and assembly packs keys into a word."""
    code, element = push(5) + SOLC, keccak(word(5)) + 1
    assert used(code, [element], [word(5)]) == set()
    assert used(code, [element, 5], [word(5)]) == {("values", 5)}
    # The length of a list in a mapping is behind a hash, and the mapping is certain without it.
    entry = word(KEY) + word(5)
    list_in_mapping = word(keccak(entry))
    assert used(code, [keccak(list_in_mapping)], [entry, list_in_mapping]) == {("mappings", 5)}


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_tracer_lists_the_small_slots_of_each_instruction():
    steps = [(7, 0x54, "0x2"), (7, 0x54, "0x5"), (9, 0x55, "0x5"), (9, 0x55, "0x12345678")]
    script = f"""
      var tracer = {TRACER};
      tracer.enter();
      {json.dumps(steps)}.forEach(function(step) {{
        tracer.step({{
          op: {{ toNumber: function() {{ return step[1]; }} }},
          getPC: function() {{ return step[0]; }},
          stack: {{ peek: function() {{ return BigInt(step[2]); }} }},
        }}, null);
      }});
      console.log(JSON.stringify(tracer.result(null, null)));"""
    done = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    outer, inner = json.loads(done.stdout)
    assert outer["at"] == [] and inner["at"] == [[7, ["2", "5"]], [9, ["5"]]]
    assert (inner["read"], inner["written"]) == (["2", "5"], ["5", "12345678"])


def test_passed_slots_belong_to_the_caller():
    code = push(5) + SOLC
    assert used(code, [5], calldata="0x11223344" + word(5).hex()) == set()
    inner = word(KEY) + word(5)
    arguments = "0x11223344" + word(KEY).hex() + word(5).hex()
    assert used(code, [keccak(inner)], [inner], arguments) == set()


@pytest.mark.parametrize("offset", [0, 3])
def test_mappings_arrays_and_nesting(offset):
    code = push(5) + SOLC
    mapping, array = word(KEY) + word(5), word(5)
    assert used(code, [keccak(mapping) + offset], [mapping]) == {("mappings", 5)}
    assert used(code, [5, keccak(array) + offset], [array]) == {("values", 5)}

    # mapping(address => mapping(address => S)), mapping(address => uint[]), S[] with a mapping in S
    nested = word(KEY + 1) + word(keccak(mapping))
    assert used(code, [keccak(nested) + offset], [mapping, nested]) == {("mappings", 5)}
    list_in_mapping = word(keccak(mapping) + 1)
    assert used(code, [keccak(list_in_mapping) + offset], [mapping, list_in_mapping]) == {
        ("mappings", 5)
    }
    mapping_in_list = word(KEY) + word(keccak(array) + 1)
    assert used(code, [5, keccak(mapping_in_list)], [array, mapping_in_list]) == {("values", 5)}


def test_mapping_in_a_namespace_and_with_a_string_key():
    code = push(5, NAMESPACE) + SOLC
    namespaced, named = word(KEY) + word(NAMESPACE), b"a name" * 7 + word(5)
    assert used(code, [keccak(namespaced)], [namespaced]) == {("mappings", NAMESPACE)}
    assert used(code, [keccak(named)], [named]) == {("mappings", 5)}


@pytest.mark.parametrize("length", [45, 64, 96])
def test_text_that_is_hashed_into_a_position_is_no_mapping(length):
    text = (b"org.example.contract.storage.position.of.the.owner" * 2)[:length]
    code = push(5) + b"\xfe" + text + SOLC
    assert used(code, [keccak(text)], [text]) == set()
    assert used(code, [keccak(text + word(5))], [text + word(5)]) == {("mappings", 5)}


def test_members_of_a_struct_at_a_constant():
    code = push(5, NAMESPACE) + SOLC
    assert used(code, [NAMESPACE + 2, NAMESPACE + 255]) == {
        ("values", NAMESPACE + 2),
        ("values", NAMESPACE + 255),
    }
    member = word(KEY) + word(NAMESPACE + 3)
    assert used(code, [keccak(member)], [member]) == {("mappings", NAMESPACE + 3)}
    # A small key is not taken for the slot.
    small = word(5) + word(NAMESPACE + 3)
    assert used(code, [keccak(small)], [small]) == {("mappings", NAMESPACE + 3)}
    # Neither before the base nor beyond its reserve, and small constants are no bases.
    assert used(code, [NAMESPACE - 1, NAMESPACE + 256, 6]) == set()
    passed = "0x11223344" + word(NAMESPACE + 2).hex()
    assert used(code, [NAMESPACE + 2], calldata=passed) == set()


def test_elements_of_an_array_whose_hash_the_compiler_evaluated():
    data = keccak(word(4))
    code = push(data, 4) + SOLC
    found = used(code, [data + 15])
    assert found == {("values", data + 15)}
    assert fold(code, values=[slot for _, slot in found]) == {"mappings": set(), "values": {4}}


def test_word_order_of_a_mapping_depends_on_the_compiler():
    solc, vyper, unknown = (push(5, 7) + tail for tail in (SOLC, VYPER, b""))
    both_small = word(5) + word(7)  # either could be the slot
    slot = keccak(both_small)
    assert used(solc, [slot], [both_small]) == {("mappings", 7)}
    assert used(vyper, [slot], [both_small]) == {("mappings", 5)}
    assert used(unknown, [slot], [both_small]) == set()
    # One word that cannot be a slot settles it.
    clear = word(5) + word(KEY)
    assert used(unknown, [keccak(clear)], [clear]) == {("mappings", 5)}


def test_only_the_word_that_the_compiler_puts_there_can_be_the_slot():
    solc, vyper, unknown = (push(5) + tail for tail in (SOLC, VYPER, b""))
    text = int.from_bytes(b"a key of thirty-two ASCII bytes.", "big")
    # Each compiler with its own word order, and a key that looks like the end of a name.
    for code, raw in ((solc, word(text) + word(5)), (vyper, word(5) + word(text))):
        assert used(code, [keccak(raw)], [raw]) == {("mappings", 5)}
        assert used(unknown, [keccak(raw)], [raw]) == {("mappings", 5)}
    # A slot that nothing explains: the small key next to it is not taken instead.
    for code, raw in ((solc, word(5) + word(KEY)), (vyper, word(KEY) + word(5))):
        assert used(code, [keccak(raw)], [raw]) == set()


def test_a_library_declares_no_small_slots():
    library = b"\x73" + bytes(range(20)) + b"\x30\x14" + push(5, NAMESPACE) + SOLC
    contract = push(5, NAMESPACE) + SOLC
    # Only the check of the own address at the very start tells: other code compares addresses too.
    similar = [b"\x5b" + library, library[:22] + b"\x18" + library[23:], library[:22], b"\x73", b""]
    assert is_library(library)
    assert not any(map(is_library, [contract, *similar]))
    assert [can_declare(slot, library) for slot in (0, 5, NAMESPACE)] == [False, False, True]
    assert [can_declare(slot, contract) for slot in (0, 5, NAMESPACE)] == [True, True, True]


def test_unrelated_hashes_explain_nothing():
    code = push(5) + SOLC
    computed, other = word(KEY) + word(KEY + 1), word(KEY) + word(5)
    assert used(code, [keccak(computed)], [computed]) == set()
    assert used(code, [keccak(other) - 1, keccak(other) + (1 << 64)], [other]) == set()


def test_nesting_is_bounded():
    preimages = [word(KEY) + word(5)]
    for _ in range(40):
        preimages.append(word(KEY) + word(keccak(preimages[-1])))
    assert used(push(5) + SOLC, [keccak(preimages[-1])], preimages) == set()


def fold(code, mappings=(), values=()):
    return fold_precomputed({"mappings": set(mappings), "values": set(values)}, code)


def test_hashes_evaluated_by_the_compiler():
    first = keccak(word(0), word(0))
    assert first == 0xAD3228B676F7D3CD4284A5443F17F1962B36E491B30A40B2405849E597BA5FB5
    role, listed = keccak(word(KEY), word(2)), keccak(word(4)) + 1
    code = push(first, role, listed, KEY, 2, 4, 9) + SOLC
    assert fold(code, values=[first, role, listed, 9]) == {"mappings": {0, 2}, "values": {4, 9}}
    # `m[0][key]`: the constant is the slot of an inner mapping.
    assert fold(code, mappings=[first]) == {"mappings": {0}, "values": set()}


@pytest.mark.parametrize("base", [NAMESPACE, NAMESPACE + 0x1F])
def test_hashes_of_a_large_base(base):
    entry = keccak(word(KEY), word(base))
    code = push(KEY, base, entry, 2, 4) + SOLC
    assert fold(code, values=[entry]) == {"mappings": {base}, "values": set()}
    # `roles[KEY].members[..]`: the constant is the slot of an inner mapping.
    assert fold(code, mappings=[entry]) == {"mappings": {base}, "values": set()}


def test_hashes_of_a_large_base_behind_the_code():
    entry = keccak(word(KEY), word(NAMESPACE))

    def code(offset):
        body = push(KEY, entry) + b"\x60" + bytes([offset]) + b"\xfe"
        return body + word(NAMESPACE) + SOLC

    at = len(push(KEY, entry)) + 3
    assert fold(code(at), values=[entry]) == {"mappings": {NAMESPACE}, "values": set()}
    # A word that no pushed offset points to is not tried.
    assert fold(code(at + 1), values=[entry]) == {"mappings": set(), "values": {entry}}


@pytest.mark.parametrize("target", [b"\x83", b"\x5f"])  # DUP4, and PUSH0 since Shanghai
def test_constants_that_the_compiler_moved_behind_the_code(target):
    """With few runs, solc copies a constant that is used often from the end of the code instead of pushing it."""
    key, base = KEY + 1, NAMESPACE + 1  # neither low byte is zero, unlike that of an ERC-7201 base
    small, large = keccak(word(key), word(5)), keccak(word(key), word(base))

    def code(*offsets, copy=b"\x39"):
        loads = [b"\x60\x20\x60" + bytes([offset]) + target + copy for offset in offsets]
        body = push(5) + b"".join(loads) + b"\x00"
        return body + word(small) + word(large) + word(key) + word(base) + SOLC

    end = len(code(0, 0)) - len(SOLC)
    both = code(end - 64, end - 32)
    assert fold(both, values=[small, large]) == {"mappings": {5, base}, "values": set()}
    # `m[KEY][other]`: the constant is the slot of an inner mapping.
    assert fold(both, mappings=[small, large]) == {"mappings": {5, base}, "values": set()}
    # A word that no code copies is no constant of it, wherever it is.
    for other in (code(end - 63, end - 32), code(0, 255), code(end - 64, end - 32, copy=b"\x37")):
        assert fold(other, values=[small, large]) == {"mappings": set(), "values": {small, large}}
    only_the_key = code(end - 64, end - 64)
    assert fold(only_the_key, values=[small, large]) == {"mappings": {5}, "values": {large}}


def test_an_array_whose_length_was_read_too():
    # Both constants are behind the code, and nothing says that the first one is a slot.
    base = NAMESPACE + 0x1F
    code = b"\xfe" + word(base) + word(keccak(word(base))) + SOLC
    # One element in 256 looks like the base of an ERC-7201 namespace, whose low byte is zero.
    rounded = 256 - keccak(word(base)) % 256
    elements = [keccak(word(base)) + index for index in (0, 1, rounded, 255)]
    assert elements[2] % 256 == 0
    assert fold(code, values=[base, *elements]) == {"mappings": set(), "values": {base}}
    assert fold(code, values=elements) == {"mappings": set(), "values": set(elements)}


def test_constants_that_are_not_such_a_hash_stay_as_they_are():
    unexplained = keccak(word(KEY), word(3))  # neither the key nor slot 3 is in the code
    for slot in (unexplained, NAMESPACE, NAMESPACE + 1):
        code = push(slot, 2) + SOLC
        assert fold(code, values=[slot, 2]) == {"mappings": set(), "values": {slot, 2}}
        assert fold(code, mappings=[slot]) == {"mappings": {slot}, "values": set()}
    assert fold(b"", values=[unexplained]) == {"mappings": set(), "values": set()}


def _hash(raw: bytes) -> int:
    return int(keccak_hex(raw), 16)


def test_places_of_a_stored_slot():
    solc, vyper = b"\x60\x05\x64solcC\x00\x08\x1c", b"\x60\x05\xa1\x65vyper\x83\x00\x03\x0a"
    inner = word(7) + word(5)
    outer = word(9) + word(_hash(inner))
    text = b"a key that is longer than a word, and not padded" + word(4)
    trace = {
        "written": [f"{slot:x}" for slot in (3, _hash(outer) + 2, _hash(text), _hash(word(6)) + 4)],
        "hashed": [f"0x{raw.hex()}" for raw in (inner, outer, text, word(6))],
    }
    assert stored_places(trace, solc) == {
        frozenset({("values", 3)}),
        frozenset({("mappings", 5)}),
        frozenset({("mappings", 4)}),
        frozenset({("values", 6)}),
    }
    # Without the name of the compiler, either word can be the slot.
    unknown = frozenset({("mappings", 5), ("mappings", 7), ("mappings", 9)})
    assert unknown in stored_places(trace, b"\x60\x05")
    swapped = {"written": [f"{_hash(inner):x}"], "hashed": [f"0x{inner.hex()}"]}
    assert stored_places(swapped, vyper) == {frozenset({("mappings", 7)})}


def test_a_computed_slot_is_its_own_place():
    text = b"org.example.storage.position.one"  # 32 bytes, but no slot
    slots = {_hash(text), 1 << 200}
    trace = {"written": [f"{slot:x}" for slot in slots], "hashed": [f"0x{text.hex()}"]}
    found = stored_places(trace, b"\x60\x05")
    assert found == {frozenset({("values", slot)}) for slot in slots}


def test_a_mapping_at_a_computed_slot_is_found_without_a_constant():
    base = 9 << 128
    inner = word(7) + word(base)
    outer = word(8) + word(_hash(inner))
    trace = {
        "written": [f"{_hash(outer):x}"],
        "hashed": [f"0x{raw.hex()}" for raw in (inner, outer)],
    }
    solc = b"\x60\x09\x60\x80\x1b\x64solcC\x00\x06\x0c"
    assert stored_places(trace, solc) == {frozenset({("mappings", base)})}
