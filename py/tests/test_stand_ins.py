"""Offline tests for code that answers in place of the contracts that a function calls."""

from __future__ import annotations

import shutil
from itertools import groupby

import httpx
import pytest
from test_abi_calls import OWNER, A, run_driver, together, verified_catalog
from test_behavior_truth import EOA, SEL, function, log, outcome, result, tree
from test_steering import run_tracer, word

from evm_atlas import behavior_truth
from evm_atlas.abi_calls import call_back, driver, forwarder
from evm_atlas.arguments import decode
from evm_atlas.behavior_truth import (
    _FILLING,
    Execution,
    Refusal,
    Skeleton,
    judge,
    judge_writes,
    outcome_of,
    replay_asked_again,
    replay_called_back,
    replay_failing,
    replay_static,
    replay_steered,
    rewrites_shown,
)
from evm_atlas.call_truth import compare, shape
from evm_atlas.compile_rate import Compiled
from evm_atlas.rpc import RpcError
from evm_atlas.split import instructions, keccak_hex
from evm_atlas.stand_ins import (
    ACCEPT,
    LISTED,
    PLAIN,
    PRESENT,
    Answer,
    failing,
    is_contract,
    new_answers,
    numbers,
    other_answers,
    otherwise,
    stand_in,
)
from evm_atlas.steering import ASKED, MAX_CHANGES, STORED

ASK, SEND = "0x70a08231", "0xa9059cbb"
TOKEN, OTHER = "0x" + "70" * 20, "0x" + "71" * 20


def run_stand_in(
    code: bytes, data: bytes, warm: set[int] | None = None, reads: tuple[int, int] = (2100, 100)
) -> tuple[bool, bytes]:
    """Execute the few instructions that a stand-in has.

    `warm` has the slots that somebody has read in this transaction, and `reads` says what reading one costs
    at first, and later.
    """
    warm, spent = set() if warm is None else warm, 0
    places, pc = {}, 0
    for op, immediate in instructions(code):
        places[pc] = op, immediate
        pc += 1 + len(immediate)
    stack, memory, pc = [], bytearray(1 << 14), 0
    binary = {
        0x03: lambda a, b: (a - b) % (1 << 256),
        0x04: lambda a, b: a // b,
        0x0A: lambda a, b: pow(a, b, 1 << 256),
        0x10: lambda a, b: int(a < b),
        0x11: lambda a, b: int(a > b),
        0x14: lambda a, b: int(a == b),
        0x20: lambda at, size: int(keccak_hex(bytes(memory[at : at + size])), 16),
    }
    while True:
        op, immediate = places[pc]
        pc += 1 + len(immediate)
        spent += 3
        if 0x60 <= op <= 0x7F:
            stack.append(int.from_bytes(immediate, "big"))
        elif op in binary:
            stack.append(binary[op](stack.pop(), stack.pop()))
        elif op == 0x35:
            at = stack.pop()
            stack.append(int.from_bytes(data[at : at + 32].ljust(32, b"\0"), "big"))
        elif op == 0x36:
            stack.append(len(data))
        elif op == 0x37:
            to, at, size = stack.pop(), stack.pop(), stack.pop()
            memory[to : to + size] = data[at : at + size].ljust(size, b"\0")
        elif op == 0x50:
            stack.pop()
        elif op == 0x54:
            slot = stack.pop()
            spent += reads[slot in warm]
            warm.add(slot)
            stack.append(slot % 7)  # whatever the chain has there
        elif op == 0x5A:
            stack.append((1 << 24) - spent)
        elif op == 0x90:
            stack[-2:] = stack[-1], stack[-2]
        elif op == 0x80:
            stack.append(stack[-1])
        elif op == 0x52:
            at = stack.pop()
            memory[at : at + 32] = stack.pop().to_bytes(32, "big")
        elif op in (0x56, 0x57):
            to = stack.pop()
            if op == 0x56 or stack.pop():
                assert places[to][0] == 0x5B
                pc = to
        elif op in (0xF3, 0xFD):
            at, size = stack.pop(), stack.pop()
            return op == 0xF3, bytes(memory[at : at + size])
        else:
            assert op == 0x5B, hex(op)


def encoded(words):
    return b"".join(value.to_bytes(32, "big") for value in words)


def test_a_stand_in_answers_by_selector_and_accepts_the_rest():
    big = ((1 << 256) - 1, *range(7))
    five = encoded((5,))
    code = stand_in({ASK: encoded(big), SEND: None, "0x00000000": five, PRESENT: b""})
    ask, send = bytes.fromhex(ASK[2:]), bytes.fromhex(SEND[2:])
    for rest in (b"", b"\xff" * 64):
        assert run_stand_in(code, ask + rest) == (True, encoded(big))
        done, reason = run_stand_in(code, send + rest)
        assert not done and len(reason) == 32 and any(reason[:4])
        assert run_stand_in(code, bytes(4) + rest) == (True, five)
        assert run_stand_in(code, b"\x01" * 4 + rest) == (True, encoded(ACCEPT))
    # Three zeros are not the selector `0x00000000`.
    for short in (b"", bytes(3), ask[:3]):
        assert run_stand_in(code, short) == (True, encoded(ACCEPT))
        assert run_stand_in(stand_in({PLAIN: None}), short)[0] is False
    assert run_stand_in(stand_in({PLAIN: None}), ask) == (True, encoded(ACCEPT))
    assert run_stand_in(stand_in({}), ask) == (True, encoded(ACCEPT))
    assert stand_in({PRESENT: None, ASK: encoded(big)}) == b""


@pytest.mark.parametrize("size", [0, 1, 31, 32, 33, 256, 257, 5000])
def test_a_stand_in_returns_as_much_as_it_should(size):
    answer = Answer(TOKEN, ASK, (0, 2**256 - 1, 0, 7), size)
    want = encoded(answer.words)[:size].ljust(size, b"\0")
    assert answer.data == want and answer._replace(words=None).data is None
    code = stand_in({ASK: want})
    assert run_stand_in(code, bytes.fromhex(ASK[2:])) == (True, want)
    assert len(code) < 800, "zeros behind the words need no code"


def test_who_wavers_says_something_else_when_asked_the_same_again():
    said = {ASK: encoded((7, 0, 1, 1 << 200)), SEND: None, PLAIN: encoded((9,))}
    steady, wavering = stand_in(said), stand_in(said, wavers=True)
    ask, warm = bytes.fromhex(ASK[2:]), set()
    # A long question must not show through where an answer is zero.
    long = ask + b"\xff" * 100
    questions = {long: (0, 1, 0, 0), b"": (0,), b"\1" * 4: (0,) * len(ACCEPT)}
    for data, again in questions.items():
        at_first = run_stand_in(steady, data)
        assert at_first[0] and at_first[1] != encoded(again)
        assert run_stand_in(wavering, data, warm) == at_first
        for _ in range(2):
            assert run_stand_in(wavering, data, warm) == (True, encoded(again))
            assert run_stand_in(steady, data, warm) == at_first, "unless it stays with what it said"
    # Another question is no repetition, nor is the same one in the next transaction.
    for other, known in (ask + b"\2", warm), (ask, warm), (long, set()):
        assert run_stand_in(wavering, other, known) == (True, said[ASK])
    refused = bytes.fromhex(SEND[2:])
    assert run_stand_in(wavering, refused, warm) == run_stand_in(wavering, refused, warm)
    assert run_stand_in(wavering, refused, warm)[0] is False
    # Before Berlin each reading costs the same, and nobody can tell.
    for cost in (50, 200, 800):
        known = set()
        both = [run_stand_in(wavering, ask, known, (cost, cost)) for _ in range(2)]
        assert both[0] == both[1]
    assert stand_in({PRESENT: None, ASK: encoded((7,))}, wavers=True) == b""


@pytest.mark.parametrize("size", [0, 1, 31, 32, 33, 256, 257, 5000])
def test_who_wavers_returns_as_much_as_before(size):
    want = Answer(TOKEN, ASK, (5,) * 8, size).data
    code, warm = stand_in({ASK: want}, wavers=True), set()
    first, second = (run_stand_in(code, bytes.fromhex(ASK[2:]), warm)[1] for _ in range(2))
    assert first == want and len(second) == size and second[256:] == want[256:]
    assert (first != second) == (size >= 32)


def test_another_answer_is_valid_for_the_same_types():
    assert otherwise(encoded(ACCEPT)) == encoded((0,) * len(ACCEPT)), "`false`, and nobody"
    assert otherwise(encoded((0, 5))) == encoded((1, 0)) and otherwise(b"") == b""
    before, after = encoded(LISTED), otherwise(encoded(LISTED))
    for kind, same in ("uint256[]", [1, 1, 1]), ("string", bytes(3)):
        members = [shape({"type": kind})]
        size = 160 if kind == "uint256[]" else 96
        assert decode(members, before[:size])[0] == [same]
        # What a text of ones begins with is zero, and stays like that.
        assert decode(members, after[:size])[0] == [[0, 0, 0] if size == 160 else same]


def test_numbers_tell_answers_apart_and_fit_most_types():
    words = {word for a in (TOKEN, OTHER) for s in (ASK, SEND) for word in numbers(a, s)}
    assert len(words) == 4 * len(ACCEPT)
    assert all(0xFFFFF < word < 1 << 32 for word in words)


def test_what_is_asked_for_the_first_time_is_accepted_then_numbered_then_refused():
    first = (Answer(TOKEN, ASK, (9,)),)
    asked = [(TOKEN, ASK), (TOKEN, PRESENT), (TOKEN, SEND), (EOA, PLAIN)]
    found = new_answers(asked, first, EOA, A)
    gone = found.pop(3)
    # Whoever has no code never said anything.
    assert gone == (Answer(EOA, PLAIN, ACCEPT), Answer(TOKEN, PRESENT, None))
    assert all(answers[:1] == first for answers in found), "what was chosen before stays"
    assert [[answer.words for answer in answers[1:]] for answers in found] == [
        [ACCEPT, ACCEPT, ACCEPT],
        [ACCEPT, numbers(TOKEN, SEND), ACCEPT],
        [ACCEPT, LISTED, ACCEPT],
        [ACCEPT, None, ACCEPT],
        [ACCEPT, ACCEPT, None],
    ]
    assert new_answers(asked[:1], first, EOA, A) == []
    # Nothing is returned for ether, so there are no numbers to tell apart.
    assert len(new_answers([(EOA, PLAIN)], (), EOA, A)) == 2
    assert len(new_answers([(EOA, PRESENT)], (), EOA, A)) == 1, "the caller makes the calls"
    # Nor does it later.
    assert new_answers([(TOKEN, ASK), (TOKEN, PLAIN)], gone, EOA, A) == []
    found = new_answers([(TOKEN, ASK), (OTHER, ASK)], gone, EOA, A)
    assert {answers[:-1] for answers in found} == {gone}
    assert {answers[-1][:2] for answers in found} == {(OTHER, ASK)}
    # Its own code is always there, whatever is said about the code of others.
    found = new_answers([(A, PRESENT), (OTHER, PRESENT)], (), EOA, A)
    assert found[-1] == (Answer(A, PRESENT, ACCEPT), Answer(OTHER, PRESENT, None))
    # The code of the caller is taken, so its answers cannot have words.
    assert new_answers([(EOA, ASK)], (), EOA, A)[1] == (Answer(EOA, ASK, ACCEPT),)


def test_a_text_or_list_is_valid_for_every_type_that_has_items():
    data = Answer(TOKEN, ASK, LISTED).data
    for name in ("string", "bytes", "uint256[]", "address[]", "bool[]", "uint8[]"):
        members = [shape({"type": name})]
        ((found,), end) = decode(members, data)
        assert len(found) == 3 and end <= len(data)
        assert compare(members, data[:end]) == "fit"


def test_calls_of_one_kind_are_refused_together():
    asked = [(TOKEN, SEND), (OTHER, SEND), (TOKEN, PLAIN), (EOA, PLAIN), (A, PRESENT)]
    refusals = new_answers(asked, (), EOA, A)[3:]
    assert [[answer.words is None for answer in answers] for answers in refusals] == [
        [True, True, False, False, False],
        [False, False, True, False, False],  # the caller may be the second one who gets ether
        [False, False, False, True, False],
    ]
    # Its own code is not refused alone: the account runs that of the function in any case.
    assert len(new_answers([(A, PRESENT)], (), EOA, A)) == 1


def test_answers_change_like_storage():
    answers = (Answer(TOKEN, ASK, (7, 8)), Answer(TOKEN, SEND, None), Answer(OTHER, ASK, (7, 5)))
    found = other_answers([(1, "LT", "7", "9", 1, ASKED)], answers)
    changed = [
        (rank, at, said[at].words)
        for rank, said in found
        for at in range(3)
        if said[at] != answers[at]
    ]
    assert len(changed) == len(found), "one answer at a time"
    # 9 and 10 give the other answer, and 8 only shows where it turns.
    assert [(at, words) for _, at, words in changed] == [
        (0, (9, 8)),
        (2, (9, 5)),
        (0, (10, 8)),
        (2, (10, 5)),
        (0, (8, 8)),
        (2, (8, 5)),
    ]
    assert [rank for rank, *_ in changed] == list(range(6))
    assert other_answers([(1, "LT", "3", "4", 1, ASKED)], answers) == []
    # Nobody had been asked yet, so it is about something else.
    assert other_answers([(1, "LT", "7", "9", 1, STORED)], answers) == []
    many = [(pc, "EQ", f"{pc + 100:x}", "7", 1, ASKED) for pc in range(99)]
    assert len(other_answers(many, answers)) == MAX_CHANGES


def test_all_who_say_the_same_change_together_first():
    # Each of several calls to a function names its own token.
    answers = (Answer(TOKEN, ASK, (7,)), Answer(OTHER, ASK, (7,)), Answer(OTHER, SEND, (7,)))
    found = other_answers([(1, "EQ", "7", "9", 1, ASKED)], answers)
    assert [(rank, [answer.words[0] for answer in said]) for rank, said in found] == [
        (0, [9, 9, 7]),
        (1, [7, 7, 9]),
        (2, [9, 7, 7]),
        (3, [7, 9, 7]),
    ]


def test_how_much_is_returned_is_steered():
    answers = (Answer(TOKEN, ASK, (5,)), Answer(OTHER, PRESENT, (5,)), Answer(OTHER, SEND, None))

    def sizes(name, left, right):
        found = other_answers([(1, name, f"{left:x}", f"{right:x}", 1, ASKED)], answers)
        assert all(said[1:] == answers[1:] and said[0].words == (5,) for _, said in found)
        return [said[0].size for _, said in found]

    whole = 32 * len(ACCEPT)
    assert sizes("EQ", whole, 101) == [101]
    assert sizes("LT", 32, whole) == [32, 31, 33], "33 gives the same answer as before"
    assert sizes("GT", whole, 2**64) == [], "nobody returns so much"


def test_nobody_can_replace_a_precompile():
    assert [is_contract(f"0x{value:040x}") for value in (0, 1, 9, 0x100, 0x200)] == [
        False,
        False,
        False,
        False,
        True,
    ]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_tracer_lists_whom_the_code_asks():
    token = "0xffffff" + TOKEN[2:]  # dirty bits are not part of an address
    steps = [
        (1, "EXTCODESIZE", token),
        (2, "STATICCALL", "0x9", token, "0x10", "0x24", "0x0", "0x20"),
        (3, "CALL", "0x9", token, "0x0", "0x20", "0x44", "0x0", "0x20"),
        (4, "CALL", "0x9", "0x5", "0x1", "0x20", "0x0", "0x0", "0x0"),
        (5, "CALL", "0x9", token, "0x0", "0x20", "0x44", "0x0", "0x20"),  # once is enough
        (6, "DELEGATECALL", "0x9", OTHER, "0x20", "0x44", "0x0", "0x20"),  # needs its own code
    ]
    assert run_tracer(steps, what="asked") == [
        [TOKEN, PRESENT],
        [TOKEN, "0x10111213"],
        [TOKEN, "0x20212223"],
        ["0x" + "5".zfill(40), PLAIN],
    ]
    assert run_tracer(steps) == []
    own = "0x" + "ab" * 20
    for looks in ((1, "SELFBALANCE"), (1, "BALANCE", own)):
        assert run_tracer([looks], what="asked") == [[own, PRESENT]]
    many = [(1, "EXTCODESIZE", hex(at)) for at in range(1000, 1100)]
    assert len(run_tracer(many, what="asked")) == 41


def call(to, data="0x", kind="CALL", sender=A, **more):
    return {"type": kind, "from": sender, "to": to, "input": data, "value": "0x0", **more}


def test_calls_that_others_can_notice_are_compared():
    def made(*calls, **root):
        return outcome_of(result("0x", calls=list(calls), to=A, **root), EOA)

    assert made(call(TOKEN, ASK), call(OTHER, SEND, value="0x5")).calls == (
        ("CALL", TOKEN, 0, ASK),
        ("CALL", OTHER, 5, SEND),
    )
    nothing = made()
    assert nothing.is_idle and not nothing.shows_writes
    unseen = [
        call(TOKEN, ASK, "STATICCALL"),
        call(TOKEN, ASK, error="execution reverted", calls=[call(OTHER, SEND)]),
        call("0x" + "4".zfill(40), "0x01"),  # solc 0.4 copies memory like that
        call(TOKEN, ASK, "STATICCALL", calls=[call(OTHER, ASK, "STATICCALL", TOKEN)]),
    ]
    assert [made(one) for one in unseen] == [nothing] * len(unseen)
    # What the other contract does on its own is no call of this one, unless it comes back.
    back = call(A, SEL, sender=TOKEN, calls=[call(OTHER, SEND)])
    inner = call(OTHER, ASK, sender=TOKEN)
    assert made(call(TOKEN, ASK, calls=[inner, back])).calls == (
        ("CALL", TOKEN, 0, ASK),
        ("CALL", OTHER, 0, SEND),
    )
    # The code in front of a skeleton is not seen, and a library of the contract is.
    front = call(behavior_truth._SKELETON, SEL, "DELEGATECALL", calls=[call(TOKEN, ASK)])
    assert made(front) == made(call(TOKEN, ASK))
    library = call(OTHER, SEL, "DELEGATECALL", calls=[call(TOKEN, ASK)])
    assert [kind for kind, *_ in made(library).calls] == ["DELEGATECALL", "CALL"]
    # Nobody notices a call of a transaction that fails.
    assert made(call(TOKEN, ASK), error="execution reverted").calls == ()
    seen = made(call(TOKEN, ASK))
    assert not seen.is_idle and seen.shows_writes
    assert judge_writes([[seen, seen]]) == "same"
    assert judge([[seen, made(call(TOKEN, SEND))]]) == "wrong"


def test_a_failed_call_that_carries_the_changes_of_others_is_not_idle():
    assert not outcome(ok=False, changes={A: [{}, {"balance": "0x1"}]}).is_idle


def test_the_caller_refuses_ether_if_it_should():
    calls = [(0, b"\x01" * 4)]
    assert run_driver(driver(A, calls, True), 1, 1) == run_driver(driver(A, calls), 1, 1)
    code = driver(A, calls, True)
    # `REVERT` with nothing stands where the code goes on if somebody calls back.
    assert code[6:11].hex() == "60006000fd" and code[11] == 0x5B
    assert driver(A, calls)[6] == 0x00


CODE = b"\x01"


class Front:
    """The original code does something else behind the code in front of it, as `alone` says."""

    def __init__(self, original, skeleton, alone):
        self.found, self.asked = {b"\x01": original, b"\x02": skeleton, b"\x03": alone}, []

    def call_batch(self, requests):
        found = []
        for _, (message, _, options) in requests:
            overrides = options["stateOverrides"]
            behind = overrides.get(behavior_truth._SKELETON)
            key = b"\x01"
            if behind:
                key = b"\x03" if behind["code"] == "0x01" else b"\x02"
            self.asked.append(key[0])
            if self.found[key] is None:
                raise RpcError("debug_traceCall", "no", -32000)
            root = self.found[key]
            driven = message["to"] != A
            found.append(together(root) if driven else result(root[0], **root[1]))
        return found


GOOD, BAD = ("0x01", {}), ("0x", {"error": "execution reverted"})


@pytest.mark.parametrize(
    ("skeleton", "alone", "verdict", "runs"),
    [
        (GOOD, BAD, "same", 2),  # no difference, so nobody asks why
        (BAD, GOOD, "wrong", 3),
        (BAD, BAD, "changed by the code in front", 3),
        (BAD, None, "error -32000", 3),
    ],
)
def test_a_difference_that_the_code_in_front_makes_does_not_count(skeleton, alone, verdict, runs):
    calls = [Execution(26_000_000, A, OWNER, 0, bytes.fromhex(SEL[2:]))]
    other = Skeleton(b"\x02", SEL, SEL, CODE)
    chain = Front(GOOD, skeleton, alone)
    single = behavior_truth.replay(chain, calls[0], CODE, other)
    assert len(chain.asked) == runs
    ((_, together_),) = behavior_truth._compare(chain, calls, CODE, other)
    for pair in (single, together_):
        assert (pair.reason if isinstance(pair, Refusal) else judge([pair])) == verdict
    assert len(chain.asked) == 2 * runs


@pytest.mark.parametrize(("block", "listed"), [(12_244_000, False), (12_244_001, True)])
def test_the_replaced_codes_cost_nothing_extra_since_berlin(block, listed):
    one = Execution(block, A, OWNER, 0, bytes.fromhex(SEL[2:]))
    messages = [behavior_truth._request(one, CODE)[1][0]]

    class Chain:
        def call_batch(self, requests):
            messages.extend(params[0] for _, params in requests)
            return [together(GOOD) for _ in requests]

    behavior_truth._run_together(Chain(), [one], [CODE])
    places = [behavior_truth._SKELETON, behavior_truth._ORIGINAL]
    for message in messages:
        seen = [entry["address"] for entry in message.get("accessList", ())]
        assert seen == (places if listed else [])
    assert len(messages) == 2


SLOT = "0x" + "4".zfill(64)


class Market:
    """Runs functions that ask other contracts. `0x02` is the skeleton.

    A function gets `ask(address, selector)`, which returns the first word or `None`, the word in its
    slot, and its argument. It returns what it returns and what it compared.
    """

    def __init__(self, original, skeleton):
        self.codes, self.answered = {"0x01": original, "0x02": skeleton}, []

    def call_batch(self, requests):
        return [self.run(*params) for _, params in requests]

    def run(self, message, _, options):
        overrides = options["stateOverrides"]
        assert all(is_contract(address) for address in overrides)
        slot = overrides[A]["stateDiff"].get(SLOT, word(0))
        start = bytes.fromhex(overrides[message["to"]]["code"][2:])
        compared, asked, found, warm = [], [], [], {}

        def ask(address, selector):
            if [address, selector] not in asked:
                asked.append([address, selector])
            if address == OWNER:
                return None if start[6] else 1
            if address == A or address not in overrides:
                return None  # nobody there says anything useful on the chain
            if overrides[address]["code"] == "0x":
                return 0  # such a call succeeds
            answer = run_stand_in(
                bytes.fromhex(overrides[address]["code"][2:]),
                bytes.fromhex(selector[2:]) if selector != PLAIN else b"",
                warm.setdefault(address, set()),
            )
            return int.from_bytes(answer[1][:32], "big") if answer[0] else None

        ask.sender, ask.is_rich = int(message["to"], 16), "balance" in overrides[A]
        ask.looks = lambda: asked.append([A, PRESENT])
        ask.has_no_code = lambda who: overrides.get(who) == {"code": "0x"}
        ask.looks_at = lambda who: asked.append([who, PRESENT])
        for _, value, data in run_driver(start, 1, 1):
            ask.value, ask.is_static = value or 0, value is None
            value, seen = self.codes[overrides[A]["code"]](
                ask, int(slot, 16), int(data[4:].hex(), 16)
            )
            compared += [
                [pc, name, f"{a:x}", f"{b:x}", 1, ASKED | STORED] for pc, name, a, b in seen
            ]
            found.append(BAD if value is None else (word(value), {}))
        if options["tracer"] == "prestateTracer":
            return {A: {"storage": {SLOT: slot}}}
        if options["tracer"].startswith("{"):
            return {"compared": compared, "asked": asked, "texts": [], "formulas": []}
        if TOKEN in overrides:
            assert overrides[A]["balance"] == behavior_truth._OWN_BALANCE
        return together(*found)


def held(ask, *_):
    held = ask(TOKEN, ASK)
    return (None, []) if held is None else (int(held >= 500), [(1, "LT", held, 500)])


def held_wrong(ask, *_):
    held = ask(TOKEN, ASK)
    return (None, []) if held is None else (int(held > 500), [])


def paid(ask, *_):
    sent = ask(OWNER, PLAIN)
    return (None if sent is None else 5), []


def paid_wrong(ask, *_):
    ask(OWNER, PLAIN)
    return 5, []


def spread(ask, *_):
    first, second = ask(TOKEN, ASK), ask(TOKEN, SEND)
    return (None if None in (first, second) else 2 * first + second), []


def spread_wrong(ask, *_):
    first, second = ask(TOKEN, ASK), ask(TOKEN, SEND)
    return (None if None in (first, second) else first + 2 * second), []


def listed(ask, *_):
    return (7 if ask(TOKEN, ASK) == 32 else None), []  # what decodes a text refuses anything else


def listed_wrong(ask, *_):
    return (8 if ask(TOKEN, ASK) == 32 else None), []


def ignored(ask, *_):
    return (None if ask(TOKEN, ASK) is None else 7 + (ask(TOKEN, SEND) is None)), []


def ignored_wrong(ask, *_):
    return (None if ask(TOKEN, ASK) is None else 7 + 0 * (ask(TOKEN, SEND) or 0)), []


def stored(ask, slot, _):
    answer = ask(f"0x{slot % (1 << 160):040x}", ASK)
    return answer, []


def stored_wrong(ask, slot, _):
    answer = ask(f"0x{slot % (1 << 160):040x}", ASK)
    return (None if answer is None else 2 * answer), []


def behind(ask, _, argument):
    if ask(TOKEN, ASK) is None:
        return None, []
    return int(argument == 9), [(1, "EQ", argument, 9)]


def behind_wrong(ask, *_):
    return (None if ask(TOKEN, ASK) is None else 0), []


def beside(ask, _, argument):
    seen = [(1, "EQ", argument, 9)]  # in the same call that asks for the first time
    if ask(TOKEN, ASK) is None:
        return 5, seen
    return 6 + (argument == 9), seen


def beside_wrong(ask, *_):
    return (5 if ask(TOKEN, ASK) is None else 6), []


def after(ask, *_):
    first = ask(TOKEN, ASK)
    if first is None:
        return None, []
    second = ask(OTHER, ASK)
    return 5 + (first == 500 and second is not None), [(1, "EQ", first, 500)]


def after_wrong(ask, *_):
    return (None if ask(TOKEN, ASK) is None else 5 + 0 * (ask(OTHER, ASK) or 0)), []


def checked(ask, *_):
    ask.looks_at(TOKEN)
    return (None if ask.has_no_code(TOKEN) else 5), []


def restricted(ask, *_):
    allowed = ask.sender == int(OTHER, 16)
    return 5 + allowed, [(1, "EQ", ask.sender, int(OTHER, 16))]


def restricted_wrong(ask, *_):
    return 5, []


def rich(ask, *_):
    ask.looks()
    return 5 + ask.is_rich, []


def named(ask, _, argument):
    who = f"0x{argument % (1 << 160):040x}"
    if who == A:
        asked = ask(A, ASK)
    else:
        asked = ask(who, ASK) if argument else ask.looks_at(who)
    return 5 + (asked is not None), []


def enough(ask, _, argument):
    ask.looks()
    held = int(behavior_truth._OWN_BALANCE, 16) if ask.is_rich else 0
    return 5 + (held >= argument), [(1, "LT", held, argument)]


def enough_wrong(ask, _, argument):
    held = int(behavior_truth._OWN_BALANCE, 16) if ask.is_rich else 0
    return 5 + (held // 2 >= argument), []


def itself(ask, _, argument):
    ask(A, ASK), ask("0x" + "1".zfill(40), PLAIN)  # nobody can stand in for these
    return 5 + (argument == 9), [(1, "EQ", argument, 9)]


def itself_wrong(ask, *_):
    return 5, []


@pytest.mark.parametrize(
    ("original", "skeleton"),
    [
        (beside, beside_wrong),  # only if the call is answered while the argument is 9
        (after, after_wrong),  # only if one call returns 500 and the one behind it is answered
        (itself, itself_wrong),
        (restricted, restricted_wrong),  # only if a certain account calls
        (checked, restricted_wrong),  # only if there is no code
        (enough, enough_wrong),  # only if it is asked for all that it has
        (rich, restricted_wrong),  # only if the contract has some ether
        (held, held_wrong),  # only if the other contract answers with 500
        (paid, paid_wrong),  # only if the caller refuses the ether
        (spread, spread_wrong),  # only if two answers differ
        (listed, listed_wrong),  # only if somebody returns a text or a list
        (ignored, ignored_wrong),  # only if the second of two calls is refused
        (stored, stored_wrong),  # only if the empty slot is filled, and somebody stands there
        (behind, behind_wrong),  # only if the first call is answered and the argument is 9
    ],
)
def test_steered_answers_notice_wrong_bodies(original, skeleton):
    calls = [Execution(9, A, OWNER, 0, bytes(4) + value.to_bytes(32, "big")) for value in (77, 78)]
    members = [shape({"type": "uint256"})]
    for other, verdict in ((original, {"same", "idle"}), (skeleton, {"wrong"})):
        pairs = replay_steered(Market(original, other), calls, members, b"\x01", b"\x02")
        assert judge(pair for _, pair in pairs) in verdict
    assert len({call[5:] for call, _ in pairs}) <= 14


def twice(ask, *_):
    """`if (token.price() >= 500) return token.price();`"""
    held = ask(TOKEN, ASK)
    return (0 if held is None or held < 500 else ask(TOKEN, ASK)), [(1, "LT", held or 0, 500)]


def twice_the_same(ask, *_):
    first, second = ask(TOKEN, ASK), ask(TOKEN, ASK)
    return (7 if first == second and first is not None else None), []


def once(ask, *_):
    held = ask(TOKEN, ASK)
    return (0 if held is None or held < 500 else held), [(1, "LT", held or 0, 500)]


def once_the_same(ask, *_):
    return (None if ask(TOKEN, ASK) is None else 7), []


def test_each_kind_of_question_fails_in_three_ways():
    held, sent, paid = (
        Answer(TOKEN, ASK, (5,)),
        Answer(TOKEN, SEND, (1,)),
        Answer(OWNER, PLAIN, (1,)),
    )
    looked, refused = Answer(TOKEN, PRESENT, (1,)), Answer(OTHER, SEND, None)
    given = (held, sent, looked, refused, paid)
    nobody = Answer(TOKEN, PRESENT, None)
    assert failing(given, OWNER, A) == [
        (held._replace(words=None), sent, looked, refused, paid),
        (held, sent._replace(words=None), looked, refused, paid),
        (held, sent, looked, refused, paid._replace(words=None)),  # the caller can only refuse
        (held._replace(words=(), size=0), sent, looked, refused, paid),
        (held, sent._replace(words=(), size=0), looked, refused, paid),
        (refused, paid, nobody),  # one address for both kinds
    ]
    assert failing((held, held._replace(address=OTHER)), OWNER, A)[0] == (
        held._replace(words=None),
        held._replace(address=OTHER, words=None),
    ), "each of several calls can name its own contract"
    assert failing((refused, looked, held._replace(address=A)), OWNER, A) == [], "nothing is left"
    # Nobody is left who could fail in another way.
    assert failing((nobody, refused), OWNER, A) == []
    # What was said does not matter any more, however long it was.
    longer = held._replace(words=(5, 6), size=64)
    assert failing((held,), OWNER, A) == failing((longer,), OWNER, A)


def crowded(slot):
    """Comparisons that take all rounds of the steering."""
    return [(pc, "EQ", slot, 1000 + 7 * pc) for pc in range(12)]


def sends(ask, slot, _):
    return (None if ask(TOKEN, SEND) is None else 7), crowded(slot)


def sends_blindly(ask, slot, _):
    ask(TOKEN, SEND)
    return 7, crowded(slot)


def sends_and_looks(ask, slot, _):
    """`require(token.code.length > 0)` behind `token.call(..)`, which succeeds if nobody is there."""
    done = ask(TOKEN, SEND)
    return (None if done is None or ask.has_no_code(TOKEN) else 7), crowded(slot)


def sends_and_reads(ask, slot, _):
    """`abi.decode(answer, (bool))`, which fails if there is no answer."""
    return (7 if ask(TOKEN, SEND) else None), crowded(slot)


def pays_back(ask, slot, _):
    """`payable(msg.sender).transfer(..)` behind a question to another contract."""
    ask(TOKEN, ASK)
    return (None if ask(OWNER, PLAIN) is None else 7), crowded(slot)


def pays_back_blindly(ask, slot, _):
    ask(TOKEN, ASK)
    ask(OWNER, PLAIN)
    return 7, crowded(slot)


@pytest.mark.parametrize(
    ("original", "skeleton"),
    [
        (sends, sends_blindly),
        (sends_and_looks, sends),
        (sends_and_reads, sends),
        (pays_back, pays_back_blindly),
    ],
)
def test_a_body_that_ignores_a_call_that_failed_is_noticed(original, skeleton):
    calls = [Execution(9, A, OWNER, 0, bytes(4) + value.to_bytes(32, "big")) for value in (77, 78)]
    members = [shape({"type": "uint256"})]
    for other in (original, skeleton):
        node = Market(original, other)
        pairs = replay_steered(node, calls, members, b"\x01", b"\x02")
        assert judge(pair for _, pair in pairs) == "same", (
            "no round is left in which the call fails"
        )
        found = replay_failing(node, pairs, b"\x01", b"\x02")
        is_right = other is original
        assert judge(pair for _, pair in found) in ({"same", "idle"} if is_right else {"wrong"})
        assert 0 < len(found) <= len(calls) * behavior_truth._MAX_FAILING
        assert not {call for call, _ in found} & {call for call, _ in pairs}, "nothing twice"
    alone = [(call, [outcome("0x01")] * 2) for call in calls]
    assert replay_failing(None, alone, b"\x01", b"\x02") == [], "they ask nobody"


def looks_and_sends(ask, *_):
    """`token.call(..)` wherever that is, and `token.code.length`."""
    ask.looks_at(TOKEN)
    done = ask(TOKEN, SEND)
    return (None if done is None else 5 + ask.has_no_code(TOKEN)), []


def sends_if_nobody_is_there(ask, *_):
    ask.looks_at(TOKEN)
    return 5 + (ask.has_no_code(TOKEN) and ask(TOKEN, SEND) == 0), []


def finds(call):
    """The call with the code that it finds at each address, which answers that differ can have in common."""
    said = {}
    for answer in call.answers:
        said.setdefault(answer.address, {})[answer.selector] = answer.data
    return call._replace(answers=tuple((who, stand_in(what)) for who, what in said.items()))


@pytest.mark.parametrize("asks", [looks_and_sends, sends_if_nobody_is_there])
def test_no_state_is_tried_twice_because_of_what_nobody_says(asks):
    node = Market(asks, asks)
    call = Execution(9, A, OWNER, 0, bytes(36))
    pairs = replay_steered(node, [call], [shape({"type": "uint256"})], b"\x01", b"\x02")
    pairs += replay_failing(node, pairs, b"\x01", b"\x02")
    tried = [finds(call) for call, _ in pairs]
    assert ((TOKEN, b""),) in {call.answers for call in tried}
    assert len(tried) == len(set(tried)) > 1


def test_what_has_failed_already_does_not_fail_again():
    """A small function gets to the refused calls in the usual rounds."""

    def sends_alone(ask, *_):
        return (None if ask(TOKEN, SEND) is None else 7), []

    node = Market(sends_alone, sends_alone)
    call = Execution(9, A, OWNER, 0, bytes(36))
    pairs = replay_steered(node, [call], [shape({"type": "uint256"})], b"\x01", b"\x02")
    tried = {call for call, _ in pairs}
    assert any(answer.words is None for call in tried for answer in call.answers)
    found = {call for call, _ in replay_failing(node, pairs, b"\x01", b"\x02")}
    assert found and not found & tried


def test_states_that_become_the_same_fail_only_once():
    """Two states that differ in an answer are one as soon as this answer fails."""

    def asks_two(ask, *_):
        return (None if ask(OTHER, ASK) is None else 7), []

    call = Execution(9, A, OWNER, 0, bytes(36))
    said = [(Answer(TOKEN, SEND, (n,)), Answer(OTHER, ASK, (1,))) for n in range(1, 20)]
    pairs = [
        (call._replace(answers=answers), [outcome(word(answers[0].words[0]))] * 2)
        for answers in said
    ]
    found = [
        call for call, _ in replay_failing(Market(asks_two, asks_two), pairs, b"\x01", b"\x02")
    ]
    assert len(found) == len(set(found)) == behavior_truth._MAX_FAILING
    refused = {answer.address for call in found for answer in call.answers if answer.words is None}
    assert refused == {TOKEN, OTHER}


@pytest.mark.parametrize(
    ("original", "skeleton"),
    [(twice, once), (once, twice), (twice_the_same, once_the_same)],
)
def test_a_body_that_asks_once_instead_of_twice_is_noticed(original, skeleton):
    """Nobody promises the same answer twice. `once` is right for a contract that asks once."""
    calls = [Execution(9, A, OWNER, 0, bytes(4) + value.to_bytes(32, "big")) for value in (77, 78)]
    members = [shape({"type": "uint256"})]
    for other, verdict in ((original, {"same", "idle"}), (skeleton, {"wrong"})):
        node = Market(original, other)
        pairs = replay_steered(node, calls, members, b"\x01", b"\x02")
        assert judge(pair for _, pair in pairs) == "same", "as long as the answers stay the same"
        found = replay_asked_again(node, pairs, b"\x01", b"\x02")
        assert judge(pair for _, pair in found) in verdict
        assert all(call.waver and call.answers for call, _ in found)
        assert len({call[5:] for call, _ in found}) <= behavior_truth._MAX_WAVERING
    alone = [(call, [outcome("0x01")] * 2) for call in calls]
    assert replay_asked_again(None, alone, b"\x01", b"\x02") == [], "they ask nobody"


def stores_the_same(ask, *_):
    """`x = x; return 7;`"""
    return (None if ask.is_static else 7), []


def stores_nothing(*_):
    return 7, []


@pytest.mark.parametrize(
    ("original", "skeleton"),
    [(stores_the_same, stores_nothing), (stores_nothing, stores_the_same)],
)
def test_a_write_that_changes_nothing_is_missed_by_whoever_allows_none(original, skeleton):
    calls = [Execution(9, A, OWNER, 0, bytes(4) + bytes([n] * 32)) for n in (7, 8)]
    for other, verdict in ((original, {"same", "idle"}), (skeleton, {"wrong"})):
        node = Market(original, other)
        pairs = behavior_truth.replay_together(node, calls, b"\x01", b"\x02")
        assert judge(pair for _, pair in pairs) == "same", "no usual call shows it"
        found = replay_static(node, pairs, b"\x01", b"\x02")
        assert judge(pair for _, pair in found) in verdict
        assert {call._replace(is_static=False) for call, _ in found} <= {call for call, _ in pairs}
    accepted, refused = [outcome("0x01")] * 2, [outcome(ok=False)] * 2
    asked = [(calls[0]._replace(value=5), accepted), (calls[1], refused)]
    assert replay_static(None, asked, b"\x01", b"\x02") == [], "nothing says how it should end"


def test_the_contract_and_precompiles_are_neither_callers_nor_stand_ins():
    def odd(ask, *_):
        ask(A, ASK)
        return 5, [(pc, "EQ", ask.sender, int(who, 16)) for pc, who in enumerate((A, OTHER, "0x4"))]

    calls = [Execution(9, A, OWNER, 0, bytes(36))]
    pairs = replay_steered(Market(odd, odd), calls, [], b"\x01", b"\x02")
    assert {call.sender for call, _ in pairs} == {OTHER}
    assert {call.answers for call, _ in pairs} == {()}


@pytest.mark.parametrize("who", ["0x" + "0" * 40, A])
def test_an_argument_that_names_nobody_gets_somebody(who):
    data = bytes(4) + int(who, 16).to_bytes(32, "big")
    calls, members = [Execution(9, A, OWNER, 0, data)], [shape({"type": "address"})]
    pairs = replay_steered(Market(named, restricted_wrong), calls, members, b"\x01", b"\x02")
    assert judge(pair for _, pair in pairs) == "wrong"
    assert {address for call, _ in pairs for address, *_ in call.answers} <= {
        A,  # which is asked for its own code
        behavior_truth._SOMEBODY,
    }


def test_an_argument_is_named_once_and_not_in_each_state():
    def odd(ask, slot, argument):
        if not argument:
            ask.looks_at("0x" + "0" * 40)
        return 5, [(slot % 1000, "EQ", slot, 77 + slot)]

    calls, members = [Execution(9, A, OWNER, 0, bytes(36))], [shape({"type": "address"})]
    pairs = replay_steered(Market(odd, odd), calls, members, b"\x01", b"\x02")
    somebody = bytes(12) + bytes.fromhex(behavior_truth._SOMEBODY[2:])
    assert sum(call.data[4:] == somebody for call, _ in pairs) == 1 < len(pairs)


def priced(ask, *_):
    return 5 + (ask.value == 700), [(1, "EQ", ask.value, 700)]


@pytest.mark.parametrize(("is_payable", "verdict"), [(True, "wrong"), (False, "same")])
def test_payable_functions_get_the_ether_that_they_want(is_payable, verdict):
    calls = [Execution(9, A, OWNER, value, bytes(36)) for value in (0, 1)]
    pairs = replay_steered(
        Market(priced, restricted_wrong), calls, [], b"\x01", b"\x02", is_payable=is_payable
    )
    assert judge([pair for _, pair in pairs] or [[outcome("0x01")] * 2]) == verdict


@pytest.mark.parametrize(("asks", "states"), [(False, 8), (True, 14)])
def test_functions_that_ask_others_get_more_calls(asks, states):
    def many(ask, slot, argument):
        if asks:
            ask(TOKEN, ASK)
        return 1, [(slot % 1000 * 1000 + argument % 1000, "EQ", slot, argument)]

    calls = [Execution(9, A, OWNER, 0, bytes(4) + (77).to_bytes(32, "big"))]
    members = [shape({"type": "uint256"})]
    pairs = replay_steered(Market(many, many), calls, members, b"\x01", b"\x02")
    assert len({call[4:] for call, _ in pairs}) == len(pairs) == states


def test_malformed_arguments_see_the_same_answers():
    said = (Answer(TOKEN, ASK, ACCEPT),)
    good = Execution(9, A, OWNER, 0, bytes(36), ((SLOT, _FILLING),), said)
    done = outcome("0x01")
    asked = []

    class Chain:
        def call_batch(self, requests):
            asked.extend(params[2]["stateOverrides"] for _, params in requests)
            raise RpcError("debug_traceCall", "no")

    pairs = [(good._replace(answers=()), [outcome()] * 2), (good, [done, done])]
    behavior_truth.replay_malformed(Chain(), pairs, [shape({"type": "address"})], b"\x01", b"\x02")
    assert asked and all(TOKEN in overrides for overrides in asked)


def test_logs_of_stand_ins_are_not_needed_to_notice_a_call():
    # Two calls that differ only in their data, to somebody who emits nothing.
    first, second = (
        outcome_of(result("0x", [log(0)], calls=[call(TOKEN, data)], to=A), EOA)
        for data in (ASK, SEND)
    )
    assert first.logs == second.logs and first != second


def execute(
    codes, account, data=b"", *, caller=int(TOKEN, 16), gas=1 << 24, static=False, seen=None
):
    """Run the code of an account, with calls to the others, and return `(succeeded, output, storage)`.

    `seen` collects `(account, data, gas)` of the calls. Only what a stand-in, a driver, and the code
    in front of a skeleton need, and a limit on gas that only counts what calls and writes cost.
    """
    places, pc = {}, 0
    for op, immediate in instructions(codes[account]):
        places[pc] = op, immediate
        pc += 1 + len(immediate)
    stack, memory, storage, pc = [], bytearray(1 << 14), {}, 0
    binary = {
        0x02: lambda a, b: a * b % (1 << 256),
        0x04: lambda a, b: a // b,
        0x0A: lambda a, b: pow(a, b, 1 << 256),
        0x10: lambda a, b: int(a < b),
        0x11: lambda a, b: int(a > b),
        0x14: lambda a, b: int(a == b),
        0x16: lambda a, b: a & b,
        0x18: lambda a, b: a ^ b,
    }
    answer = b""
    while True:
        op, immediate = places[pc]
        pc += 1 + len(immediate)
        if 0x60 <= op <= 0x7F:
            stack.append(int.from_bytes(immediate, "big"))
        elif op in binary:
            stack.append(binary[op](stack.pop(), stack.pop()))
        elif op == 0x15:
            stack.append(int(not stack.pop()))
        elif op in (0x32, 0x33, 0x36, 0x3D, 0x5A):
            known = {0x32: 1, 0x33: caller, 0x36: len(data), 0x3D: len(answer), 0x5A: gas}
            stack.append(known[op])
        elif op == 0x35:
            at = stack.pop()
            stack.append(int.from_bytes(data[at : at + 32].ljust(32, b"\0"), "big"))
        elif op in (0x37, 0x3E):
            to, at, size = stack.pop(), stack.pop(), stack.pop()
            memory[to : to + size] = (data if op == 0x37 else answer)[at : at + size]
        elif op in (0x80, 0x84):
            stack.append(stack[0x7F - op])
        elif op == 0x50:
            stack.pop()
        elif op == 0x51:
            at = stack.pop()
            stack.append(int.from_bytes(memory[at : at + 32], "big"))
        elif op == 0x52:
            at = stack.pop()
            memory[at : at + 32] = stack.pop().to_bytes(32, "big")
        elif op == 0x54:
            gas -= 2_100
            stack.append(OLD[stack.pop()])
        elif op == 0xA0:
            gas -= 375 + 8 * stack[-2]
            if static:
                return False, b"", {}
            at, size = stack.pop(), stack.pop()
            storage["log"] = bytes(memory[at : at + size])
        elif op == 0x55:
            gas -= 20_000
            if static or gas < 0:
                return False, b"", {}
            slot = stack.pop()
            storage[slot] = stack.pop()
        elif op in (0xF1, 0xF4):
            given, to = stack.pop(), f"0x{stack.pop():040x}"
            value = stack.pop() if op == 0xF1 else 0
            at, size, out_at, out_size = (stack.pop() for _ in range(4))
            sent = bytes(memory[at : at + size])
            assert (out_at, out_size) == (0, 0) and value in (0, 1) and given <= gas
            if static and value:
                return False, b"", {}  # not only the call fails
            if seen is not None:
                seen.append((to, sent, given, value))
            done, answer = False, b""
            if to in codes:
                more = {"caller": int(account, 16), "gas": given, "static": static, "seen": seen}
                done, answer, _ = execute(codes, to, sent, **more)
            stack.append(int(done))
        elif op in (0x56, 0x57):
            to = stack.pop()
            if op == 0x56 or stack.pop():
                assert places[to][0] == 0x5B
                pc = to
        elif op == 0x00:
            return True, b"", storage
        elif op in (0xF3, 0xFD):
            at, size = stack.pop(), stack.pop()
            return op == 0xF3, bytes(memory[at : at + size]), storage
        else:
            assert op == 0x5B, hex(op)


NEW = tuple((word(slot), word(1000 + slot)) for slot in (4, 1 << 255, 5))
OLD = {int(slot, 16): 7 + at for at, (slot, _) in enumerate(NEW)}
WRITTEN = {"log": encoded(OLD.values()), **{int(s, 16): int(value, 16) for s, value in NEW}}
FRONT = forwarder(SEL, SEND, OTHER, OTHER, NEW)


def test_a_stand_in_calls_back_before_it_answers():
    for data in (bytes.fromhex(ASK[2:]), b""):
        said = {ASK: encoded((7, 8)), PLAIN: encoded((9,))}
        for answers in (said, {ASK: None, PLAIN: None}, {}):
            seen = []
            codes = {TOKEN: stand_in(answers, A, len(NEW)), A: FRONT}
            alone = execute({TOKEN: stand_in(answers)}, TOKEN, data)
            assert execute(codes, TOKEN, data, seen=seen) == alone  # and it needs no answer
            (to, message, gas, value), second = seen
            assert second == (to, message, gas, 1) and value == 0
            assert to == A and gas >= (22_100 + 256 + 100) * len(NEW) + 375 + 1_000
            # This is what the code in front of both versions understands.
            assert execute(codes, A, message, gas=gas) == (True, b"", WRITTEN)
            # Nothing is written in a static call, and the answer is the same.
            assert execute(codes, A, message, gas=gas, static=True)[0] is False
            seen = []
            assert execute(codes, TOKEN, data, static=True, seen=seen) == alone
            assert len(seen) == 1
    assert stand_in({PRESENT: None}, A, 3) == b""
    seven = {ASK: encoded((7,))}
    assert stand_in(seven, A, 0) == stand_in(seven)


def test_nobody_calls_back_without_the_gas_for_it():
    front = forwarder(SEL, SEND, OTHER, OTHER, NEW[:1])
    codes, needed = {TOKEN: stand_in({}, A, 1), A: front}, 4 * (5_000 + 26_000)
    for gas, calls in ((2_300, 0), (needed, 0), (needed + 1, 2)):
        seen = []
        assert execute(codes, TOKEN, gas=gas, seen=seen)[:2] == (True, encoded(ACCEPT))
        assert len(seen) == calls


def test_the_caller_calls_back_unless_it_refuses():
    calls = [(0, b"\x01" * 4)]
    for refuses, count in ((False, 2), (True, 0)):
        seen, code = [], driver(A, calls, refuses, len(NEW))
        done, _, _ = execute({OWNER: code, A: FRONT}, OWNER, caller=int(A, 16), seen=seen)
        assert (done, len(seen)) == (not refuses, count)
        # If it starts the transaction, it makes its calls and nothing else.
        assert run_driver(code, 1, 1) == run_driver(driver(A, calls), 1, 1)
    # The code in front stops after this message, and never asks for a function with it.
    (_, message, *_), _ = _calls_back(OWNER)
    assert execute({A: FRONT}, A, message) == (True, b"", WRITTEN)


def _calls_back(account):
    seen = []
    execute({account: call_back(A, len(NEW), 0) + b"\0", A: FRONT}, account, seen=seen)
    return seen


def test_only_a_call_back_rewrites_slots():
    (_, message, *_), _ = _calls_back(TOKEN)
    others = [b"", message[:4], message[:31], message + b"\0", bytes(32), message[:31] + b"\x08"]
    for data in others:
        seen = []
        done, _, storage = execute({A: FRONT, OTHER: b"\0"}, A, data, seen=seen)
        assert done and storage == {}
        assert [to for to, *_ in seen] == [OTHER]  # the code behind it gets the call
    assert call_back(A, 0, 6) == b""
    assert forwarder(SEL, SEND, OTHER, TOKEN, ()) == forwarder(SEL, SEND, OTHER, TOKEN)


class Reentered:
    """A contract that pays, and what its slot holds before and after the payment.

    `versions` map the code to a function of both words that returns `(output, calls)`.
    """

    def __init__(self, original, skeleton, slots=(SLOT,), *, shows=True):
        self.versions, self.slots = {"0x01": original, "0x02": skeleton}, slots
        self.shows, self.rewritten = shows, []

    def call_batch(self, requests):
        return [self.run(*params) for _, params in requests]

    def run(self, message, _, options):
        overrides = options["stateOverrides"]
        if options["tracer"] == "prestateTracer":
            return {A: {"storage": dict.fromkeys(self.slots, word(3))}}
        named = overrides[A]["code"], (overrides.get(behavior_truth._SKELETON) or {}).get("code")
        found = {}
        for rewritten in self.expected():
            for code in ("0x01", "0x02"):
                front = behavior_truth.place(bytes.fromhex(code[2:]), A, rewritten)
                found[front[A]["code"], code] = code, rewritten
        version, rewritten = found[named]
        self.rewritten.append(rewritten)
        # Everybody who could be called got the same number of slots to rewrite.
        assert (
            overrides[TOKEN]["code"][2:]
            == stand_in({SEND: encoded(ACCEPT)}, A, len(rewritten)).hex()
        )
        assert overrides[TOKEN]["balance"] == behavior_truth._BALANCE  # to send ether back
        start = bytes.fromhex(overrides[OWNER]["code"][2:])
        assert start == driver(A, [(0, bytes.fromhex(SEL[2:]))], False, len(rewritten))
        value = self.versions[version](3, *(int(new, 16) for _, new in rewritten))
        if value is None:
            return together(BAD)
        changes = {A: {"storage": dict(rewritten)}} if self.shows else {}
        return together((word(value), {"to": A, "calls": [call(TOKEN, SEND)]}), **changes)

    def expected(self):
        turned = [(slot, "0x" + "01" * 31 + "00") for slot in self.slots]
        return [tuple(turned[: behavior_truth._MAX_REWRITTEN]), *((slot,) for slot in turned)]


def before(old, *_):
    return old


def behind_the_call(_, new, *rest):
    return new


def strict(old, *new):
    return old if len(new) == 1 else None  # not if all slots change


def strict_wrong(old, *new):
    return new[0] if len(new) == 1 else None


MANY = tuple(word(slot) for slot in range(9))


@pytest.mark.parametrize(
    ("original", "skeleton", "slots", "verdict", "runs"),
    [
        (before, before, (SLOT,), "same", 1),
        (before, behind_the_call, (SLOT,), "wrong", 1),
        (behind_the_call, before, (SLOT,), "wrong", 1),
        (before, behind_the_call, MANY, "wrong", 1),
        (strict, strict, MANY[:3], "same", 4),
        (strict, strict_wrong, MANY[:3], "wrong", 4),
        (strict, strict, MANY, "same", 7),
        (lambda *_: None, before, (SLOT,), "wrong", 1),
        (before, before, (), "not_replayed", 0),
    ],
)
def test_reads_on_the_wrong_side_of_a_call_are_noticed(original, skeleton, slots, verdict, runs):
    said = (Answer(TOKEN, SEND, ACCEPT),)
    one = Execution(26_000_000, A, OWNER, 0, bytes.fromhex(SEL[2:]), (), said)
    done = outcome("0x01")._replace(calls=(("CALL", TOKEN, 0, SEND),))
    chain = Reentered(original, skeleton, slots)
    other = b"\x02"
    real = one._replace(answers=())  # nobody calls back there
    failed, idle = outcome(ok=False), outcome("0x01")
    given = [
        (real, [done, done]),
        (one, [failed, failed]),
        (one, [idle, idle]),
        (one, [done, done]),
    ]
    given.append((one, Refusal("no")))
    pairs = replay_called_back(chain, given, b"\x01", other)
    assert judge(pair for _, pair in pairs) == verdict
    assert len(pairs) == runs and all(call.rewritten for call, _ in pairs)
    assert {call._replace(rewritten=()) for call, _ in pairs} <= {one}
    if verdict == "same":
        assert any(rewrites_shown(call, pair[0]) for call, pair in pairs)


PAYS = {"right()": "0x12345678", "wrong()": "0x23456789", "mute()": "0x3456789a"}


class Payer:
    """Answers each function of `PAYS` with a word and a call. The storage only changes if told so."""

    refuses_storage = False

    def block_number(self):
        return 26_000_256

    def call_batch(self, requests):
        (_, (*_, options)), *more = requests
        if self.refuses_storage and not more and options["tracer"] == "prestateTracer":
            raise RpcError("debug_traceCall", "no", -32001)
        return [self.run(*params) for _, params in requests]

    def run(self, message, _, options):
        overrides = options["stateOverrides"]
        if options["tracer"] == "prestateTracer":
            return {A: {"storage": {SLOT: word(3)}}}
        if options["tracer"].startswith("{"):
            return {"compared": [], "asked": [[TOKEN, SEND]], "texts": [], "formulas": []}
        front = bytes.fromhex(overrides[A]["code"][2:])
        is_skeleton = (overrides.get(behavior_truth._SKELETON) or {}).get("code") == "0xaa"
        new = bytes.fromhex("01" * 31 + "00")
        found, changes = [], {}
        for _, _, data in run_driver(bytes.fromhex(overrides[message["to"]]["code"][2:]), 1, 1):
            name = {selector: name for name, selector in PAYS.items()}["0x" + data[:4].hex()]
            told = new in front and name != "mute()"  # which only gives its callee a little gas
            changes = {A: {"storage": {SLOT: "0x" + new.hex()}}} if told else {}
            value = 4 if told and is_skeleton and name == "wrong()" else 3
            found.append((word(value), {"to": A, "calls": [call(TOKEN, SEND)]}))
        return together(*found, **changes)


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_the_report_says_whether_somebody_called_back(tmp_path, monkeypatch, split):
    abi = [{"type": "function", "name": name[:-2], "inputs": []} for name in PAYS]
    db = verified_catalog(tmp_path / "verified.db", [(b"\x01\x02", abi, "0.8.28")], split)
    monkeypatch.setattr(
        behavior_truth, "declared_types", lambda _: dict.fromkeys(PAYS.values(), NONE)
    )
    logged = {"typeDescriptions": {"typeIdentifier": "t_function_event_nonpayable$__$returns$__$"}}
    event = {"eventCall": {"nodeType": "FunctionCall", "expression": logged}}
    bodies = [function(name[:-2], s, 1, statement=event) for name, s in PAYS.items()]
    skeleton = Compiled(None, runtime=b"\xaa", ast=tree(*bodies))
    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    monkeypatch.setattr(behavior_truth, "compile_skeleton", lambda *_: skeleton)
    report = behavior_truth.evaluate_behavior(db, tmp_path / "evm-atlas", Payer())
    assert (report["same"], report["wrong"]) == (2, 1)
    assert report["called_back"] == {"same": 1, "wrong": 1, "unseen": 1}
    assert report["calls"]["refused"] == {}
    replayed = report["calls"]["replayed"]
    if split == "dev":
        (failure,) = report["failures"]
        assert failure["selector"] == PAYS["wrong()"]
        assert failure["rewritten"] == {SLOT: "0x" + "01" * 31 + "00"}
    else:
        assert "failures" not in report
    # If the node does not say which slots there are, the report says so.
    node = Payer()
    node.refuses_storage = True
    report = behavior_truth.evaluate_behavior(db, tmp_path / "evm-atlas", node)
    assert report["called_back"] == {"same": 0, "wrong": 0, "unseen": 3}
    assert report["calls"]["refused"] == {"error -32001": 2 * len(PAYS)}  # two states each
    assert 0 < report["calls"]["replayed"] < replayed


class LatePayer(Payer):
    """Takes longer than anybody waits for one of its answers."""

    def __init__(self, late):
        self.late, self.asked = late, 0

    def call_batch(self, requests):
        self.asked += 1
        if self.asked == self.late:
            raise httpx.ReadTimeout("timed out")
        return super().call_batch(requests)


def test_what_was_found_before_a_long_loop_counts(tmp_path, monkeypatch):
    """Whichever answer about a function comes too late, it is the last one that anybody waits for."""
    abi = [{"type": "function", "name": "wrong", "inputs": []}]
    db = verified_catalog(tmp_path / "verified.db", [(b"\x01\x02", abi, "0.8.28")])
    selector = PAYS["wrong()"]
    returns_a_number = {selector: (("", ()), ("uint256", ()))}
    monkeypatch.setattr(behavior_truth, "declared_types", lambda _: returns_a_number)
    skeleton = Compiled(None, runtime=b"\xaa", ast=tree(function("wrong", selector, 1)))
    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    monkeypatch.setattr(behavior_truth, "compile_skeleton", lambda *_: skeleton)
    verdicts = []
    late, node = 0, LatePayer(0)
    while node.asked >= late:
        late += 1
        node = LatePayer(late)
        report = behavior_truth.evaluate_behavior(db, tmp_path / "evm-atlas", node)
        (verdict,) = [v for v in ("same", "wrong", "idle", "not_replayed") if report[v]]
        refused = report["calls"]["refused"]
        if late == 1:
            # That was about numbers and addresses to call the functions with. It can do without.
            assert (verdict, refused, node.asked > 1) == ("wrong", {}, True)
        elif node.asked >= late:
            assert node.asked == late and refused["no answer in time"]
            verdicts.append(verdict)
    assert (verdict, refused) == ("wrong", {}), "nothing was late"
    # Each verdict stays until there is a better one.
    assert [verdict for verdict, _ in groupby(verdicts)] == ["not_replayed", "same", "wrong"]


def test_a_slot_that_became_zero_was_rewritten():
    one = Execution(9, A, OWNER, 0, bytes(4), (), (), ((SLOT, word(0)),))
    zeroed = {SLOT: word(3)}
    assert rewrites_shown(one, outcome(changes={A: [zeroed, {}]}))
    assert rewrites_shown(one, outcome(changes={A: [{}, {"storage": zeroed}]}))
    assert not rewrites_shown(one, outcome(changes={A: [{}, {"balance": "0x1"}]}))
    assert not rewrites_shown(one, outcome(changes={TOKEN: [zeroed, {}]}))


NONE = (("", ()), ("", ()))


def test_those_who_call_back_do_so_on_different_ways():
    ways = [[ASK], [ASK, SEND], [ASK, SEND], [SEND, SEND], [SEND]]
    pairs = []
    for at, way in enumerate(ways):
        said = (Answer(TOKEN, SEND, (at,)),)
        calls = tuple(("CALL", TOKEN, at, selector + f"{at:064x}") for selector in way)
        done = outcome("0x01")._replace(calls=calls)
        pairs.append((Execution(26_000_000, A, OWNER, 0, bytes(4), (), said), [done, done]))
    asked = []

    class Chain:
        def call_batch(self, requests):
            asked.extend(
                options["stateOverrides"][TOKEN]["code"] for _, (_, _, options) in requests
            )
            raise RpcError("debug_traceCall", "no")

    def tried(given):
        asked.clear()
        found = replay_called_back(Chain(), given, b"\x01", b"\x02")
        assert all(isinstance(pair, Refusal) for _, pair in found)
        codes = [
            "0x" + stand_in({SEND: Answer("", SEND, (at,)).data}).hex() for at in range(len(ways))
        ]
        return [codes.index(code) for code in asked]

    assert tried(pairs) == [1, 3]  # those with two calls, but not in the same way
    assert tried(pairs[1:3]) == [1, 2]
    assert tried(pairs[:1]) == [0]
