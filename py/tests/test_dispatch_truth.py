"""Offline tests for judging functions by calling them. A small EVM stands in for the node."""

from __future__ import annotations

import json
import sqlite3

import pytest
from test_flow_truth import catalog

from evm_atlas import cli
from evm_atlas.dispatch_truth import (
    _MAX_TOGETHER,
    _STRANGER,
    _TRACER,
    answered,
    caller,
    declared_selectors,
    evaluate_dispatch,
    neighbours,
    overlooked,
    possible_selectors,
    surroundings,
)
from evm_atlas.rpc import RpcError
from evm_atlas.split import keccak_hex

A = "0x" + "aa" * 20
ADMIN = "0x5132a183e9f3cb7c848b0aac5ae0c4f0491b7ab2"  # ends with a zero bit
WORD = 1 << 256


def run(code, sender, data, origin, storage, call, transient=None, *, damaged=False):
    """Run `code`, return the jumps that it takes and the slots that it reads."""
    pc, stack, memory, jumps, read = 0, [], bytearray(4096), {}, set()
    pop = stack.pop
    binary = {
        0x01: lambda a, b: a + b,
        0x03: lambda a, b: a - b,
        0x06: lambda a, b: a % b,
        0x10: lambda a, b: a < b,
        0x11: lambda a, b: a > b,
        0x14: lambda a, b: a == b,
        0x16: lambda a, b: a & b,
        0x17: lambda a, b: a | b,
        0x1B: lambda a, b: b << a,
        0x1C: lambda a, b: b >> a,
    }
    while pc < len(code):
        op, at = code[pc], pc
        pc += 1
        if op in binary:
            stack.append(int(binary[op](pop(), pop())) % WORD)
        elif 0x60 <= op <= 0x7F:
            stack.append(int.from_bytes(code[pc : pc + op - 0x5F], "big"))
            pc += op - 0x5F
        elif 0x80 <= op <= 0x8F:
            stack.append(stack[0x7F - op])
        elif op in (0x32, 0x33, 0x36):
            stack.append({0x32: int(origin, 16), 0x33: int(sender, 16), 0x36: len(data)}[op])
        elif op == 0x35:
            start = pop()
            stack.append(int.from_bytes(data[start : start + 32].ljust(32, b"\0"), "big"))
        elif op == 0x15:
            stack.append(int(pop() == 0))
        elif op == 0x50:
            pop()
        elif op == 0x90:
            stack[-1], stack[-2] = stack[-2], stack[-1]
        elif op == 0x52:
            start, word = pop(), pop()
            memory[start : start + 32] = word.to_bytes(32, "big")
        elif op == 0x54:
            slot = f"0x{pop():064x}"
            read.add(slot)
            stack.append(int(storage.get(slot, "0x0"), 16))
        elif op == 0x5C:
            stack.append(transient.get(pop(), 0))
        elif op == 0x5D:
            slot, transient[slot] = pop(), pop()
        elif op in (0x56, 0x57):
            target = pop()
            pc = target if op == 0x56 or pop() else pc
            jumps[f"{at}:{pc}"] = None
            if pc != at + 1 and code[pc] != 0x5B:
                assert damaged, "jump to something else than a JUMPDEST"
                break
        elif op == 0xF1:
            _, target, value, start, size, *_ = (pop() for _ in range(7))
            assert value == 0
            call(f"0x{target:040x}", bytes(memory[start : start + size]))
            stack.append(1)
        elif op in (0x00, 0xFD):
            break
        else:
            assert op == 0x5B, f"opcode {op:#x} at {at}"
    return " ".join(jumps), read


class Node:
    """Answers `debug_traceCall` for the caller and one contract."""

    def __init__(self, storage=(), refuses=(), addresses=(A,), damaged=False):
        self.damaged = damaged
        self.addresses = addresses
        self.storage, self.refuses = dict(storage), refuses
        self.senders, self.most = [], 0

    def block_number(self):
        return 30_000_256

    def call_batch(self, requests):
        return [self.answer(*request) for request in requests]

    def answer(self, method, params):
        message, block, options = params
        assert (method, block) == ("debug_traceCall", hex(30_000_000))
        sender, accounts = message["to"], options["stateOverrides"]
        if sender in self.refuses:
            raise RpcError(-32000, "no")
        code = {address: bytes.fromhex(a.get("code", "0x")[2:]) for address, a in accounts.items()}
        (account,) = accounts.keys() & set(self.addresses)
        overrides = accounts[account]
        assert ("state" in overrides) != ("stateDiff" in overrides)
        storage = overrides.get("state", self.storage | overrides.get("stateDiff", {}))
        made, read, transient = [], set(), {}

        def call(target, data):
            assert target == account
            jumps, slots = run(
                code[account],
                sender,
                data,
                message["from"],
                storage,
                None,
                transient,
                damaged=self.damaged,
            )
            made.append(jumps)
            read.update(slots)

        run(
            code[sender],
            message["from"],
            bytes.fromhex(message["data"][2:]),
            message["from"],
            {},
            call,
        )
        if options["tracer"] == "prestateTracer":
            return {account: {"storage": {slot: storage.get(slot, "0x0") for slot in read}}}
        assert options["tracer"] == _TRACER
        self.senders.append(sender)
        self.most = max(self.most, len(made))
        return made


def dispatcher(*selectors, before=""):
    """Like solc's: `before`, then a comparison with each selector, then a fallback that stops."""
    code = bytes.fromhex(before + "60003560e01c")
    end = len(code) + 11 * len(selectors) + 1
    for at, selector in enumerate(selectors):
        code += b"\x80\x63" + bytes.fromhex(selector[2:]) + b"\x14\x61"
        code += (end + 2 * at).to_bytes(2, "big") + b"\x57"
    return code + b"\x00" + b"\x5b\x00" * len(selectors)


X, Y, Z = "0x11223344", "0x11223345", "0xffffffff"


def test_a_function_is_one_that_the_code_compares_with():
    node = Node()
    code = dispatcher(X, Y, Z)
    asked = {X, Y, Z, "0x00000000", "0x11223346", "0x80000000"}
    assert answered(node, A, code, asked, asked, 30_000_000) == {X, Y, Z}
    # The neighbours of a function can be functions too, and must not count as unknown.
    assert neighbours(X)[0] == Y
    assert answered(node, A, code, {X}, {X, Y, Z}, 30_000_000) == {X}


@pytest.mark.parametrize("pivot", ["80000000", "00001000"])
def test_a_binary_search_is_not_a_comparison(pivot):
    # `if (sig > pivot)` leads to two different ends, and no function exists. Hardly any random
    # selector is below the second pivot, only the neighbours are.
    code = bytes.fromhex("60003560e01c63" + pivot + "10601057005b00")
    for step in (-1, 0, 1):
        asked = {f"0x{int(pivot, 16) + step:08x}"}
        assert answered(Node(), A, code, asked, asked, 30_000_000) == set()


def test_two_functions_can_share_a_jump():
    # if (sig == X || sig == Y) without a jump in between. As a control, Y would hide X.
    compared = "8063" + X[2:] + "149063" + Y[2:] + "1417"
    code = bytes.fromhex("60003560e01c" + compared + "601957005b00")
    assert answered(Node(), A, code, {X}, {X, Y}, 30_000_000) == {X}


@pytest.mark.parametrize("shift", [0, 1, 5, 12, 20, 24])
def test_a_table_for_some_bits_is_not_a_comparison(shift):
    # Solar jumps to an entry for up to 8 adjacent bits. This contract has 256 entries and no functions.
    head = f"60ff60003560e01c60{shift:02x}1c16800160120156"  # jump to 18 + 2 * (bits of sig)
    code = bytes.fromhex(head + "5b00" * 256)
    asked = [f"0x{(at * 0x9E3779B1) % (1 << 32):08x}" for at in range(1, 40)]
    assert not [s for s in asked if answered(Node(), A, code, {s}, {s}, 30_000_000)]


@pytest.mark.parametrize("lists", [1, 7, 22, 64, 67, 101, 149, 254, 256])
def test_choosing_a_list_by_the_remainder_is_not_a_comparison(lists):
    # This contract has as many lists and no functions.
    # Vyper jumps to a list like this. Jumping there does not mean that the list has the selector.
    head = f"61{lists:04x}60003560e01c06800160100156"  # jump to 16 + 2 * (sig % lists)
    code = bytes.fromhex(head + "5b00" * lists)
    asked = [f"0x{0x5000 + at:08x}" for at in range(0, lists, 6)]
    # One at a time, as together the neighbours of some reach the lists of others.
    assert not [s for s in asked if answered(Node(), A, code, {s}, {s}, 30_000_000)]
    # Neither is a constant behind that code, such as the seconds of a week, overlooked.
    assert overlooked(Node(), A, code + bytes.fromhex("6300093a80"), set(), 30_000_000) == set()


def test_a_function_in_a_list_is_found():
    # Each of 67 lists compares with one selector: jump to 32 + 32 * (sig % 67).
    head = bytes.fromhex("604360003560e01c0660051b60200156").ljust(32, b"\0")
    known = {f"0x{0x5000 + at:08x}" for at in range(67)}
    lists = [
        bytes.fromhex(f"5b60003560e01c63{selector[2:]}146108805700").ljust(32, b"\0")
        for selector in sorted(known, key=lambda selector: int(selector, 16) % 67)
    ]
    code = head + b"".join(lists) + b"\x5b\x00"
    assert code[0x880] == 0x5B
    others = {f"0x{0x5000 + 67 + at:08x}" for at in range(67)}
    assert answered(Node(), A, code, known | others, known | others, 30_000_000) == known


def test_many_selectors_are_asked_in_several_calls():
    selectors = [f"0x{0x1000 + 16 * n:08x}" for n in range(100)]
    node = Node()
    found = answered(node, A, dispatcher(*selectors), set(selectors), set(selectors), 30_000_000)
    assert found == set(selectors)
    assert node.most == _MAX_TOGETHER < 4 * len(selectors) / 3


ONLY_FOR_THE_ADMIN = f"73{ADMIN[2:]}3314601b57005b"


def test_a_function_for_the_admin_is_found_by_calling_as_the_admin():
    node = Node()
    code = dispatcher(X, before=ONLY_FOR_THE_ADMIN)
    assert answered(node, A, code, {X, Z}, {X, Z}, 30_000_000) == {X}
    assert node.senders[0] == _STRANGER and ADMIN in node.senders


def test_the_admin_can_also_be_in_storage():
    # if (msg.sender != sload(5)) stop
    code = dispatcher(X, before="600554331460095700" + "5b")
    node = Node({f"0x{5:064x}": "0x" + ADMIN[2:].zfill(64)})
    assert answered(node, A, code, {X, Z}, {X, Z}, 30_000_000) == {X}
    assert surroundings(node, A, code, 30_000_000) == ([ADMIN], ())


def test_a_list_of_callers_is_filled():
    # if (!sload(5)) stop
    code = dispatcher(X, before="600554600757005b")
    node = Node()
    assert answered(node, A, code, {X, Z}, {X, Z}, 30_000_000) == {X}
    assert set(node.senders) == {_STRANGER}


def test_the_owner_can_have_to_start_the_transaction():
    # if (tx.origin != ADMIN) stop
    code = dispatcher(X, before=ONLY_FOR_THE_ADMIN.replace("3314", "3214"))
    assert answered(Node(), A, code, {X, Z}, {X, Z}, 30_000_000) == {X}


def test_a_lock_that_an_earlier_call_left_does_not_matter():
    # if (tload(2)) stop; tstore(2, 1)
    code = dispatcher(X, before="60025c15600857005b" + "600160025d")
    assert answered(Node(), A, code, {X, Z}, {X, Z}, 30_000_000) == {X}


def test_what_only_the_first_call_does_is_no_function():
    # if (tload(2)) stop; tstore(2, 1), as in a fallback that pays each caller once
    code = bytes.fromhex("60025c600b57" + "600160025d" + "5b00")
    assert answered(Node(), A, code, {X}, {X}, 30_000_000) == set()


def test_what_a_function_changes_does_not_make_the_next_one_exist():
    # if (sig == X) tstore(2, 1); else if (tload(2)) goto the end. An unknown selector has to follow X, too.
    code = bytes.fromhex(
        "60003560e01c8063" + X[2:] + "14601757" + "60025c601e5700" + "5b600160025d00" + "5b00"
    )
    assert code[0x17] == code[0x1E] == 0x5B
    assert answered(Node(), A, code, {X, Z}, {X, Z}, 30_000_000) == {X}


def test_a_node_that_cannot_trace_judges_nothing():
    code = dispatcher(X, before=ONLY_FOR_THE_ADMIN)
    assert answered(Node(refuses=[_STRANGER]), A, code, {X}, {X}, 30_000_000) is None
    assert answered(Node(refuses=[ADMIN]), A, code, {X}, {X}, 30_000_000) == set()


@pytest.mark.parametrize(
    ("constant", "selectors"),
    [
        ("6311223344", {"0x11223344"}),
        ("62223344", {"0x00223344"}),  # solc drops the leading zeros
        ("7f11223344" + "00" * 28, {"0x11223344"}),
        ("6411223344" + "00", {"0x11223344"}),
        ("7f11223344" + "00" * 27 + "01", set()),
        ("61" + "3344", set()),
        ("630000ffff", set()),
        ("630000fffe", set()),
        ("63ffff0000", set()),
        ("63ffffffff", set()),
        ("62ffffff", set()),
        ("65631122334455", set()),  # inside of another constant
        ("63112233", {"0x00112233"}),  # cut off at the end
    ],
)
def test_constants_that_a_dispatcher_could_compare(constant, selectors):
    assert possible_selectors(bytes.fromhex(constant)) == selectors


def test_a_function_can_be_where_no_jump_is_taken():
    # if (sig != X) goto the end; what follows belongs to X
    code = bytes.fromhex("60003560e01c63" + X[2:] + "1415601157005b00")
    assert answered(Node(), A, code, {X, Y}, {X, Y}, 30_000_000) == {X}


def test_a_comparison_that_jumps_nowhere_is_no_function():
    # As in a deployed contract whose code lost three bytes before a `JUMPDEST`.
    code = dispatcher(X, Y)
    end = code.index(b"\x57", code.index(bytes.fromhex(Y[2:])))
    damaged = code[: end - 1] + bytes([code[end - 1] + 1]) + code[end:]
    assert answered(Node(), A, code, {X, Y}, {X, Y}, 30_000_000) == {X, Y}
    assert answered(Node(damaged=True), A, damaged, {X, Y}, {X, Y}, 30_000_000) == {X}


def test_a_constant_is_overlooked_only_if_the_code_compares_calldata_with_it():
    node = Node()
    only_pushed = bytes.fromhex("635566778850005b00")
    assert overlooked(node, A, only_pushed, set(), 30_000_000) == set()
    assert overlooked(node, A, dispatcher(X, Y), {X}, 30_000_000) == {Y}
    assert overlooked(node, A, dispatcher(X, Y), {X, Y}, 30_000_000) == set()
    # Two that are next to each other must not count as unknown for each other.
    assert overlooked(node, A, dispatcher(X, Y), set(), 30_000_000) == {X, Y}
    calls = len(node.senders)
    code = dispatcher(X, before=ONLY_FOR_THE_ADMIN)
    assert overlooked(node, A, code, set(), 30_000_000) == set()
    # 64 + 256 unknown ones, six neighbours, and X. No other circumstances are tried.
    assert len(node.senders) == calls + 3


def test_a_function_that_only_the_storage_knows_is_not_overlooked():
    # A diamond: if (sload(sig) == 0) stop. The constant is there for a call to another contract.
    code = bytes.fromhex("63" + X[2:] + "5060003560e01c5415601257005b00")
    assert code[0x12] == 0x5B
    node = Node({f"0x{int(X, 16):064x}": "0x1"})
    assert answered(node, A, code, {X}, {X}, 30_000_000) == {X}
    assert overlooked(node, A, code, set(), 30_000_000) == set()


def test_a_node_that_does_not_try_the_constants_is_no_answer():
    code = dispatcher(X, before=ONLY_FOR_THE_ADMIN)
    assert overlooked(Node(refuses=[_STRANGER]), A, code, set(), 30_000_000) is None


def test_the_called_code_cannot_start_the_caller():
    calls = []
    run(caller(A), A, bytes.fromhex("11223344"), _STRANGER, {}, lambda *call: calls.append(call))
    assert calls == []
    run(caller(A), A, bytes.fromhex("1122334455667788"), A, {}, lambda *call: calls.append(call))
    assert calls == [(A, bytes.fromhex(s).ljust(0x204, b"\0")) for s in ("11223344", "55667788")]


def function(name, *types):
    return {"type": "function", "name": name, "inputs": [{"type": t} for t in types]}


def selector_of(signature):
    return keccak_hex(signature.encode())[:10]


F, G, H = (selector_of(signature) for signature in ("f(uint256)", "g()", "h()"))


def judged_catalog(path, split, *contracts):
    """Create a catalog from `(address, code, functions found, ABI)`."""
    catalog(path, [(address, code, 7) for address, code, _, _ in contracts], split)
    conn = sqlite3.connect(path)
    conn.execute("ALTER TABLE bytecodes ADD COLUMN analysis_json")
    conn.execute(
        "CREATE TABLE verified_ground_truth"
        " (codehash, abi_json, compiler_version, compiler, sources_json)"
    )
    for _, code, found, abi in contracts:
        analysis = json.dumps({"dispatch": {"functions": [{"selector": s} for s in found]}})
        conn.execute(
            "UPDATE bytecodes SET analysis_json = ? WHERE codehash = ?",
            (analysis, keccak_hex(code)),
        )
        if abi is not None:
            conn.execute(
                "INSERT INTO verified_ground_truth VALUES (?, ?, '0.8.20', 'solc', '{}')",
                (keccak_hex(code), json.dumps(abi)),
            )
    conn.commit()
    conn.close()
    return path


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_functions_are_judged_by_the_abi_and_then_by_calling(tmp_path, monkeypatch, capsys, split):
    abi = [function("f", "uint256"), function("g"), function("h"), {"type": "event", "name": "E"}]
    code = dispatcher(F, G, X)  # the optimizer dropped `h()`, and the ABI has no X
    db = judged_catalog(tmp_path / "c.db", split, (A, code, [F, X, Z], abi))
    monkeypatch.setattr(cli, "ArchiveRpcClient", lambda url: Context(Node()))
    assert cli.main(["dispatch-eval", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    counts = {"in_abi": 1, "confirmed": 1, "unconfirmed": 1, "missed": 1, "not_in_code": 1}
    assert {name: report[name] for name in counts} == counts
    assert (report["found"], report["not_judged"], report["block"]) == (3, 0, 30_000_000)
    assert (report["precision"], report["recall"]) == (0.6667, 0.6667)
    if split == "dev":
        (failure,) = report["failures"]
        assert (failure["unconfirmed"], failure["missed"]) == ([Z], [f"{G} (g())"])
        assert set(report["by_stratum"]) == {"solidity 0.8"}
    else:
        assert not any(text in out for text in (F, G, H, X, Z, A[2:], keccak_hex(code)))
        assert set(report["by_stratum"]) == {"other"}
        assert not {"failures", "not_judged_contracts"} & set(report)


class Context:
    def __init__(self, value):
        self.value = value

    def __enter__(self):
        return self.value

    def __exit__(self, *_):
        return None


def test_contracts_without_an_abi_are_judged_up_to_a_limit(tmp_path):
    other = "0x" + "ab" * 20
    code, longer = dispatcher(X, Y), dispatcher(X, Y) + b"\x00"
    rows = [(A, code, [X, Z], None), (other, longer, [X], None)]
    db = judged_catalog(tmp_path / "c.db", "dev", *rows)
    assert evaluate_dispatch(db, Node(), contracts=0)["contracts"] == 0
    report = evaluate_dispatch(db, Node(addresses=(A, other)), contracts=5)
    # Nobody knows which functions such a contract has, so nothing counts as missed.
    assert (report["contracts"], report["confirmed"], report["unconfirmed"]) == (2, 2, 1)
    assert (report["missed"], report["precision"]) == (0, 0.6667)
    # The constants of the code still show that both have another function.
    assert (report["overlooked"], report["recall"]) == (2, 0.5)
    assert [f["overlooked"] for f in report["failures"] if "overlooked" in f] == [[Y], [Y]]


def test_functions_that_no_node_judged_do_not_count(tmp_path):
    abi = [function("g"), function("h")]
    db = judged_catalog(tmp_path / "c.db", "dev", (A, dispatcher(G, X), [G, X], abi))
    report = evaluate_dispatch(db, Node(refuses=[_STRANGER]))
    assert (report["not_judged"], report["precision"], report["recall"]) == (2, 1.0, 1.0)
    assert (report["overlooked"], report["constants_not_judged"]) == (0, 1)
    assert report["failures"] == []
    assert report["not_judged_contracts"] == [keccak_hex(dispatcher(G, X))]


def test_constants_that_no_node_tried_are_counted(tmp_path):
    db = judged_catalog(tmp_path / "c.db", "dev", (A, dispatcher(X), [], None))
    report = evaluate_dispatch(db, Node(refuses=[_STRANGER]))
    assert (report["overlooked"], report["constants_not_judged"]) == (0, 1)
    judged = evaluate_dispatch(db, Node())
    assert (judged["constants_not_judged"], judged["not_judged_contracts"]) == (0, [])


def test_functions_without_a_usable_name_are_skipped():
    abi = [function("g"), function(""), {"type": "function"}, "x", {"type": "constructor"}]
    assert declared_selectors(abi) == {G: "g()"}
    assert declared_selectors(None) == {}


def test_a_missing_catalog_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        evaluate_dispatch(tmp_path / "none.db", Node())
