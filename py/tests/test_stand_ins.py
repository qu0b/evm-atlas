"""Offline tests for code that answers in place of the contracts that a function calls."""

from __future__ import annotations

import shutil

import pytest
from test_abi_calls import OWNER, A, run_driver, together
from test_behavior_truth import EOA, SEL, log, outcome, result
from test_steering import run_tracer, word

from evm_atlas import behavior_truth
from evm_atlas.abi_calls import driver
from evm_atlas.behavior_truth import (
    _FILLING,
    Execution,
    Refusal,
    Skeleton,
    judge,
    judge_writes,
    outcome_of,
    replay_steered,
)
from evm_atlas.call_truth import shape
from evm_atlas.rpc import RpcError
from evm_atlas.split import instructions
from evm_atlas.stand_ins import (
    ACCEPT,
    PLAIN,
    PRESENT,
    Answer,
    is_contract,
    new_answers,
    numbers,
    other_answers,
    stand_in,
)
from evm_atlas.steering import MAX_CHANGES

ASK, SEND = "0x70a08231", "0xa9059cbb"
TOKEN, OTHER = "0x" + "70" * 20, "0x" + "71" * 20


def run_stand_in(code: bytes, data: bytes) -> tuple[bool, bytes]:
    """Execute the few instructions that a stand-in has."""
    places, pc = {}, 0
    for op, immediate in instructions(code):
        places[pc] = op, immediate
        pc += 1 + len(immediate)
    stack, memory, pc = [], bytearray(1 << 12), 0
    binary = {
        0x04: lambda a, b: a // b,
        0x0A: lambda a, b: pow(a, b, 1 << 256),
        0x10: lambda a, b: int(a < b),
        0x14: lambda a, b: int(a == b),
    }
    while True:
        op, immediate = places[pc]
        pc += 1 + len(immediate)
        if 0x60 <= op <= 0x7F:
            stack.append(int.from_bytes(immediate, "big"))
        elif op in binary:
            stack.append(binary[op](stack.pop(), stack.pop()))
        elif op == 0x35:
            at = stack.pop()
            stack.append(int.from_bytes(data[at : at + 32].ljust(32, b"\0"), "big"))
        elif op == 0x36:
            stack.append(len(data))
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
    code = stand_in({ASK: big, SEND: None, "0x00000000": (5,), PRESENT: ACCEPT})
    ask, send = bytes.fromhex(ASK[2:]), bytes.fromhex(SEND[2:])
    for rest in (b"", b"\xff" * 64):
        assert run_stand_in(code, ask + rest) == (True, encoded(big))
        done, reason = run_stand_in(code, send + rest)
        assert not done and len(reason) == 32 and any(reason[:4])
        assert run_stand_in(code, bytes(4) + rest) == (True, encoded((5,)))
        assert run_stand_in(code, b"\x01" * 4 + rest) == (True, encoded(ACCEPT))
    # Three zeros are not the selector `0x00000000`.
    for short in (b"", bytes(3), ask[:3]):
        assert run_stand_in(code, short) == (True, encoded(ACCEPT))
        assert run_stand_in(stand_in({PLAIN: None}), short)[0] is False
    assert run_stand_in(stand_in({PLAIN: None}), ask) == (True, encoded(ACCEPT))
    assert run_stand_in(stand_in({}), ask) == (True, encoded(ACCEPT))
    assert stand_in({PRESENT: None, ASK: big}) == b""


def test_numbers_tell_answers_apart_and_fit_most_types():
    words = {word for a in (TOKEN, OTHER) for s in (ASK, SEND) for word in numbers(a, s)}
    assert len(words) == 4 * len(ACCEPT)
    assert all(0xFFFFF < word < 1 << 32 for word in words)


def test_what_is_asked_for_the_first_time_is_accepted_then_numbered_then_refused():
    first = (Answer(TOKEN, ASK, (9,)),)
    asked = [(TOKEN, ASK), (TOKEN, PRESENT), (TOKEN, SEND), (EOA, PLAIN)]
    found = new_answers(asked, first, EOA, A)
    assert all(answers[:1] == first for answers in found), "what was chosen before stays"
    assert [[words for *_, words in answers[1:]] for answers in found] == [
        [ACCEPT, ACCEPT, ACCEPT],
        [ACCEPT, numbers(TOKEN, SEND), ACCEPT],
        [None, ACCEPT, ACCEPT],  # it has no code
        [ACCEPT, None, ACCEPT],
        [ACCEPT, ACCEPT, None],
    ]
    assert new_answers(asked[:1], first, EOA, A) == []
    # Nothing is returned for ether, so there are no numbers to tell apart.
    assert len(new_answers([(EOA, PLAIN)], (), EOA, A)) == 2
    assert len(new_answers([(EOA, PRESENT)], (), EOA, A)) == 1, "the caller makes the calls"
    # The code of the caller is taken, so its answers cannot have words.
    assert new_answers([(EOA, ASK)], (), EOA, A)[1] == (Answer(EOA, ASK, ACCEPT),)


def test_calls_of_one_kind_are_refused_together():
    asked = [(TOKEN, SEND), (OTHER, SEND), (TOKEN, PLAIN), (EOA, PLAIN), (A, PRESENT)]
    refusals = new_answers(asked, (), EOA, A)[2:]
    assert [[words is None for *_, words in answers] for answers in refusals] == [
        [True, True, False, False, False],
        [False, False, True, False, False],  # the caller may be the second one who gets ether
        [False, False, False, True, False],
    ]
    # Its own code is not refused alone: the account runs that of the function in any case.
    assert len(new_answers([(A, PRESENT)], (), EOA, A)) == 1


def test_answers_change_like_storage():
    answers = (Answer(TOKEN, ASK, (7, 8)), Answer(TOKEN, SEND, None), Answer(OTHER, ASK, (7, 5)))
    found = other_answers([(1, "LT", "7", "9", 1)], answers)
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
        (0, (10, 8)),
        (0, (8, 8)),
        (2, (9, 5)),
        (2, (10, 5)),
        (2, (8, 5)),
    ]
    assert [rank for rank, *_ in changed] == list(range(6))
    assert other_answers([(1, "LT", "3", "4", 1)], answers) == []
    many = [(pc, "EQ", f"{pc + 100:x}", "7", 1) for pc in range(99)]
    assert len(other_answers(many, answers)) == MAX_CHANGES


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
        compared, asked, found = [], [], []

        def ask(address, selector):
            if [address, selector] not in asked:
                asked.append([address, selector])
            if address == OWNER:
                return None if start[6] else 1
            if address == A or address not in overrides:
                return None  # nobody there says anything useful on the chain
            answer = run_stand_in(
                bytes.fromhex(overrides[address]["code"][2:]),
                bytes.fromhex(selector[2:]) if selector != PLAIN else b"",
            )
            return int.from_bytes(answer[1][:32], "big") if answer[0] else None

        ask.sender, ask.is_rich = int(message["to"], 16), "balance" in overrides[A]
        ask.looks = lambda: asked.append([A, PRESENT])
        ask.has_no_code = lambda who: overrides.get(who) == {"code": "0x"}
        ask.looks_at = lambda who: asked.append([who, PRESENT])
        for _, ask.value, data in run_driver(start, 1, 1):
            value, seen = self.codes[overrides[A]["code"]](
                ask, int(slot, 16), int(data[4:].hex(), 16)
            )
            compared += [[pc, name, f"{a:x}", f"{b:x}", 1] for pc, name, a, b in seen]
            found.append(BAD if value is None else (word(value), {}))
        if options["tracer"] == "prestateTracer":
            return {A: {"storage": {SLOT: slot}}}
        if options["tracer"].startswith("{"):
            return {"compared": compared, "asked": asked}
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
