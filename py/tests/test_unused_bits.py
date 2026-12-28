"""Offline tests for calls with bits that belong to no value of an argument."""

from __future__ import annotations

import json
import random
import time

import pytest
from test_abi_calls import EVERYTHING, OWNER, Node, run_driver, together, verified_catalog
from test_arguments import NESTED, filled, members, word
from test_behavior_truth import code_at, function, tree
from test_flow_truth import A

from evm_atlas import behavior_truth
from evm_atlas.abi_calls import MAX_TOGETHER, _unused_bits, widened, with_unused_bits
from evm_atlas.arguments import LONGEST, Arguments, encode
from evm_atlas.behavior_truth import Execution, Outcome, Refusal, judge, replay_unused_bits
from evm_atlas.call_truth import in_range, shape
from evm_atlas.compile_rate import Compiled
from evm_atlas.rpc import RpcError
from evm_atlas.skeleton_abi import keccak256_hex
from evm_atlas.steering import MAX_CHANGES, other_arguments

SELECTOR = b"\x01\x02\x03\x04"
ADDRESS = (1 << 160) - 1
GOOD = SELECTOR + word(0xABCD) + word(1)
TWO = members("address", "bool")


def words(shapes, data):
    return {path: w for path, kind, w in Arguments(shapes, data).places if kind not in LONGEST}


@pytest.mark.parametrize("seed", range(20))
def test_only_unused_bits_change(seed):
    rng = random.Random(seed)
    shapes = [shape(param) for param in rng.choice([EVERYTHING, [NESTED, *EVERYTHING]])]
    datas = [SELECTOR + encode(shapes, [filled(rng, s) for s in shapes]) for _ in range(2)]
    everywhere, alone = with_unused_bits(datas, shapes, "seed")
    assert len(everywhere) == len(alone) == MAX_TOGETHER
    for group, times in ((everywhere, 0), (alone, 1)):
        for at, data in enumerate(group):
            good = datas[at % 2]
            assert len(data) == len(good) and data[:4] == SELECTOR
            kinds = {p: k for p, k, _ in Arguments(shapes, good).places if k not in LONGEST}
            before, after = words(shapes, good), words(shapes, data)
            changed = [path for path in kinds if before[path] != after[path]]
            narrow = [path for path, kind in kinds.items() if _unused_bits(kind)]
            assert changed == narrow if not times else len(changed) == times
            for path in changed:
                bits, unused = before[path] ^ after[path], _unused_bits(kinds[path])
                assert bits >> unused.start << unused.start == bits < 1 << unused.stop
                assert not in_range(after[path], kinds[path])


def test_each_word_is_changed_alone():
    shapes = members("address", "uint256", "bool[]", "bytes4")
    data = SELECTOR + encode(shapes, [5, 6, [1, 0], 7 << 224])
    _, alone = with_unused_bits([data], shapes, "")
    before = words(shapes, data)
    changed = [
        path for other in alone for path, w in words(shapes, other).items() if w != before[path]
    ]
    assert changed == [(0,), (2, 0), (2, 1), (3,), (0,), (2, 0)]


def test_calls_without_unused_bits():
    full = members("uint256", "bytes32", "string", "int256[]")
    data = SELECTOR + encode(full, [5, 6, b"text", [7]])
    assert with_unused_bits([data], full, "") == with_unused_bits([], TWO, "") == []
    # One word that has some is not asked twice.
    one = members("address")
    (group,) = with_unused_bits([SELECTOR + word(5)], one, "")
    assert len(set(group)) == len(group) == MAX_TOGETHER
    (_, _, element) = widened(members("address[2][]")[0])
    assert element == ("array", 64, (("word", 32, "uint256"), 2))


def steered(name, left, right, data, *, in_parts=True, shapes=TWO):
    wide = [widened(item) for item in shapes]
    asked = [(7, name, f"{left:x}", f"{right:x}", 1, 0)]
    found = other_arguments(asked, wide, [data], in_parts=in_parts)
    return [words(wide, other)[(0,)] for other in found]


def test_a_part_of_a_word_gets_what_the_code_asks_for():
    high = 0xA1B2C3D4E5F6A7B8C9D0E1F2
    dirty = high << 160 | 0xABCD
    data = SELECTOR + word(dirty) + word(1)
    assert steered("EQ", high, 0x1234, data)[0] == 0x1234 << 160 | 0xABCD
    assert steered("ISZERO", high, 0, data)[0] == 0xABCD
    highest = [word >> 248 for word in steered("LT", high >> 88, 0x50, data)[:3]]
    assert highest == [0x4F, 0x50, 0x51], "the highest byte alone"
    assert steered("EQ", dirty, 2, data)[0] == 2, "all of it"
    # Bits at the lower end, as in `bytes4`.
    low = 0xA1B2C3 << 200 | 0xD4
    data = SELECTOR + word(0x01FFC9A7 << 224 | low) + word(1)
    found = steered("EQ", low, 7, data, shapes=members("bytes4", "bool"))
    assert found[0] == 0x01FFC9A7 << 224 | 7
    # Any number has small ones in it, so that is only tried for random words.
    assert steered("EQ", high, 0x1234, SELECTOR + word(dirty) + word(1), in_parts=False) == []


def test_parts_of_words_come_before_guesses_about_lengths():
    """A decoder compares sizes, and any size can be a sum with the length of a list in it. There is only
    room for some guesses, and four lists have enough of them."""
    wide = [widened(shape({"type": "address[]"}))]
    asked, datas = [], []
    highs = 0xA1B2C3D4E5F6A7B8C9D0E1F2, 0x9C5293E4CC64E1EB52BCB2DF, 0xCCADF5B3, 0x6CC0854DDAC0
    for high, count in zip(highs, (5, 2, 3, 2), strict=True):
        datas.append(SELECTOR + encode(wide, [[high << 160 | 5] * count]))
        size, end = len(datas[-1]), 4 + 32 * (2 + count)
        seen = [(21, "LT", size, 4), (375, "LT", size - 4, 32), (402, "GT", 32, 1 << 32)]
        seen += [(420, "GT", 68, size), (445, "GT", end, size), (453, "GT", count, 1 << 32)]
        seen.append((1099, "EQ", 0x99, high))
        asked += [(pc, name, f"{left:x}", f"{right:x}", 1, 0) for pc, name, left, right in seen]
    found = other_arguments(asked, wide, datas, in_parts=True)
    firsts = [Arguments(wide, data).values[0][:1] for data in found]
    assert len(found) == MAX_CHANGES and firsts.count([0x99 << 160 | 5]) == len(datas)


class Bits(Node):
    """Runs codes that take the words of a call and note what they compare."""

    def __init__(self, codes):
        super().__init__({})
        self.codes, self.rounds = codes, 0

    def run(self, method, params):
        options = params[2]
        if options["tracer"] == "prestateTracer":
            return {}
        overrides = options["stateOverrides"]
        made = run_driver(bytes.fromhex(overrides[params[0]["to"]]["code"][2:]), 1, 1)
        code, compared, found = self.codes[code_at(overrides, A)], [], []
        for *_, data in made:
            seen = []
            found.append(code([int.from_bytes(data[4:36], "big"), data], seen))
            compared += [[*item[:2], f"{item[2]:x}", f"{item[3]:x}", 1, 0] for item in seen]
        if options["tracer"].startswith("{"):
            assert code_at(overrides, A) != "0xaa", "the skeleton must not choose its own tests"
            return {"compared": compared, "asked": [], "texts": [], "formulas": []}
        self.rounds += 1
        self.requests += [data for *_, data in made]
        return together(
            *(("0x", {"error": "no"}) if v is None else (f"0x{v:064x}", {}) for v in found)
        )


def ignoring(call, _):
    return call[0] & ADDRESS


def refusing(call, _):
    return None if call[0] >> 160 or int.from_bytes(call[1][36:68], "big") >> 1 else call[0]


def asking(wanted, instead=lambda call: 99):
    """Code that does something else if the bits above an address have the `wanted` value."""

    def code(call, seen):
        seen.append((7, "EQ", call[0] >> 160, wanted))
        return instead(call) if call[0] >> 160 == wanted else call[0] & ADDRESS

    return code


def answer(value, succeeded=True):
    return Outcome(succeeded, f"0x{value:064x}", [], {})


def replayed(original, skeleton=ignoring, *, usual=(True,), shapes=TWO, data=GOOD):
    call = Execution(9, A, OWNER, 0, data)
    pairs = [(call._replace(value=1), [answer(5)] * 2), (call._replace(data=b"lost"), Refusal("x"))]
    pairs += [(call, [answer(0xABCD, succeeded)] * 2) for succeeded in usual]
    node = Bits({"0x01": original, "0x02": skeleton})
    found = replay_unused_bits(node, pairs, shapes, b"\x01", lambda: skeleton and b"\x02")
    assert all(call.value == 0 and call.sender == OWNER for call, _ in found)
    return found, node


def test_a_body_that_does_not_ask_for_unused_bits_is_noticed():
    found, node = replayed(asking(0x1234))
    assert judge(pair for _, pair in found) == "wrong"
    asked = {call.data[4:36] for call, pair in found if pair[0] != pair[1]}
    assert asked == {word(0x1234 << 160 | 0xABCD)}
    # What does nothing else is the same, and each round costs requests.
    found, node = replayed(ignoring)
    assert judge(pair for _, pair in found) == "same" and len(found) == 2 * MAX_TOGETHER
    found, node = replayed(asking(0x1234), asking(0x1234))
    assert judge(pair for _, pair in found) == "same"
    # Two rounds with random bits, and one with what the code asks for. It asks again there, but no place in
    # the code is steered twice. Each round runs the original code alone, and then both.
    assert node.rounds == 3 * 3


def test_code_that_refuses_unused_bits_needs_no_body_for_them():
    found, node = replayed(refusing)
    assert found == [] and node.rounds == 2, "nothing is steered then"
    # The skeleton would take these calls. If one of them is refused, the others are run without it.
    seen = []

    def some(call, _):
        return None if call[0] >> 255 else call[0] & ADDRESS

    found, node = replayed(some, lambda call, _: seen.append(call[0]) or call[0] & ADDRESS)
    assert found and judge(pair for _, pair in found) == "same"
    assert not any(value >> 255 for value in seen)


def test_code_that_wants_unused_bits():
    """`require(raw >> 160 == 0x77)` refuses all usual calls, and the body is a `revert`."""
    wanted = asking(0x77, lambda call: 7)

    def original(call, seen):
        return 7 if wanted(call, seen) == 7 else None

    found, _ = replayed(original, lambda *_: None, usual=(False,))
    assert judge(pair for _, pair in found) == "wrong"
    # If some usual calls are accepted, there is something else to begin with.
    found, node = replayed(original, lambda *_: None, usual=(False, True))
    assert found == [] and node.rounds == 2


def test_nothing_is_asked_without_a_skeleton_that_takes_such_calls():
    found, node = replayed(ignoring, None)
    assert found == [] and node.rounds == 1
    full = members("uint256", "bytes32")
    assert replayed(ignoring, shapes=full, data=GOOD)[1].rounds == 0
    # Nor for calls with texts elsewhere, or if the node does not answer.
    texts = members("bytes", "address")
    data = Arguments(texts, SELECTOR + encode(texts, [b"abc", 5])).moved({(0,): 99})
    assert replayed(ignoring, shapes=texts, data=data)[1].rounds == 0


def test_calls_that_the_node_does_not_run_are_counted():
    class Silent(Bits):
        def call_batch(self, requests):
            raise RpcError("debug_traceCall", "no", code=-32000)

    class Endless(Bits):
        def run(self, method, params):
            found = super().run(method, params)
            return found if "compared" in found else {"callTracer": {"error": "out of gas"}}

    call = Execution(9, A, OWNER, 0, GOOD)
    pairs = [(call, [answer(0xABCD)] * 2)]
    for node, reason in ((Silent, "error -32000"), (Endless, "calls did not finish")):
        found = replay_unused_bits(
            node({"0x01": ignoring}), pairs, TWO, b"\x01", lambda: pytest.fail("nothing to run")
        )
        assert len(found) == 2 * MAX_TOGETHER and judge(pair for _, pair in found) == "not_replayed"
        assert {pair.reason for _, pair in found} == {reason}


NAMES = {name: keccak256_hex(f"{name}(address)")[:10] for name in ("right", "wrong")}


@pytest.mark.parametrize("split", ["dev", "holdout"])
@pytest.mark.parametrize("header", ["", "// needs via-IR", "struct"])
def test_the_report_counts_bodies_that_miss_unused_bits(tmp_path, monkeypatch, split, header):
    abi = [{"type": "function", "name": name, "inputs": [{"type": "address"}]} for name in NAMES]
    abi.append({"type": "function", "name": "plain", "inputs": [{"type": "uint256"}]})
    db = verified_catalog(tmp_path / "verified.db", [(b"\x01\x02", abi, "0.7.6")], split)
    names = {**NAMES, "plain": keccak256_hex("plain(uint256)")[:10]}
    bodies = [function(name, selector, 1) for name, selector in names.items()]
    sources = []

    def compile_one(_, source, outputs, *__):
        sources.append(source)
        if source.startswith("pragma abicoder v1;\n"):
            time.sleep(0.05)  # long enough for the other function to ask, too
            if header == "struct":
                return Compiled("TypeError")
            return Compiled(None, runtime=b"\xbb", ast=tree(*bodies))
        return Compiled(None, runtime=b"\xaa", ast=tree(*bodies))

    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    monkeypatch.setattr(behavior_truth, "needs_via_ir", lambda source: "via-IR" in header)
    monkeypatch.setattr(behavior_truth, "compile_skeleton", compile_one)

    def original(call, seen):
        hidden = call[1][:4].hex() == NAMES["wrong"][2:]
        return asking(0x1234)(call, seen) if hidden else ignoring(call, seen)

    def plain(code):
        """`code`, but one of the functions returns all of its word."""
        is_plain = names["plain"][2:]
        return lambda call, seen: call[0] if call[1][:4].hex() == is_plain else code(call, seen)

    def strict(call, _):
        return None if call[0] >> 160 else call[0]

    node = Bits({"0x0102": plain(original), "0xaa": plain(strict), "0xbb": plain(ignoring)})
    report = behavior_truth.evaluate_behavior(db, tmp_path / "evm-atlas", node)
    is_asked = not header
    assert (report["same"], report["wrong"]) == ((2, 1) if is_asked else (3, 0))
    expected = {"same": is_asked, "wrong": is_asked, "idle": 0, "not_replayed": 0}
    assert report["unused_bits"] == expected
    assert [stratum["unused_bits"] for stratum in report["by_stratum"].values()] == [expected]
    # Once for the syntax tree and once for the code, although two functions ask for it at the same time.
    times = {"": 2, "// needs via-IR": 0, "struct": 1}
    assert sources.count("pragma abicoder v1;\nsource") == times[header]
    if split == "dev" and is_asked:
        (failure,) = report["failures"]
        assert failure["selector"] == NAMES["wrong"]
        assert int(failure["data"][10:74], 16) >> 160 == 0x1234
    else:
        assert not report.get("failures")
        assert split == "dev" or NAMES["wrong"] not in json.dumps(report)
