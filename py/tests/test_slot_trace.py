"""Offline tests for deriving variables from the slots and hashes of an execution."""

from __future__ import annotations

import pytest

from evm_atlas.slot_trace import fold_precomputed, used_variables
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
    assert used(code, [keccak(array) + offset], [array]) == {("values", 5)}

    # mapping(address => mapping(address => S)), mapping(address => uint[]), S[] with a mapping in S
    nested = word(KEY + 1) + word(keccak(mapping))
    assert used(code, [keccak(nested) + offset], [mapping, nested]) == {("mappings", 5)}
    list_in_mapping = word(keccak(mapping) + 1)
    assert used(code, [keccak(list_in_mapping) + offset], [mapping, list_in_mapping]) == {
        ("mappings", 5)
    }
    mapping_in_list = word(KEY) + word(keccak(array) + 1)
    assert used(code, [keccak(mapping_in_list)], [array, mapping_in_list]) == {("values", 5)}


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


def test_constants_that_are_not_such_a_hash_stay_as_they_are():
    unexplained = keccak(word(KEY), word(3))  # neither the key nor slot 3 is in the code
    for slot in (unexplained, NAMESPACE, NAMESPACE + 1):
        code = push(slot, 2) + SOLC
        assert fold(code, values=[slot, 2]) == {"mappings": set(), "values": {slot, 2}}
        assert fold(code, mappings=[slot]) == {"mappings": {slot}, "values": set()}
    assert fold(b"", values=[unexplained]) == {"mappings": set(), "values": set()}
