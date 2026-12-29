"""Offline tests for recording what made-up calls show."""

from __future__ import annotations

import json
import sqlite3

import httpx
import pytest
from test_abi_calls import run_driver
from test_flow_truth import SOLC, A, B, catalog
from test_split import write_exe
from test_stand_ins import run_stand_in

from evm_atlas import called_activity, cli
from evm_atlas.activity_truth import Activity, evaluate_activity
from evm_atlas.behavior_truth import Execution, MadeUp
from evm_atlas.call_truth import shape
from evm_atlas.called_activity import observe_calls, trace_activity
from evm_atlas.rpc import RpcError
from evm_atlas.slot_trace import TRACER
from evm_atlas.split import keccak_hex

SEL, OTHER, STRANGER = "0x11223344", "0x55667788", "0x" + "5e" * 20
THIRD = "0x99aabbcc"
EVENT, ERROR, NO_PRICE = "0x" + "e7" * 32, "0xbadc0de5", "0x0badf00d"
EMPTY, USED = "0x" + "0" * 64, "0x" + "1".zfill(64)
# The compiler evaluated the hash that says where the elements of the array at slot 1 are.
ELEMENTS = keccak_hex(bytes.fromhex(USED[2:]))
# The slots 0 and 1 are constants of the code, and so are the event and the error.
CODE = b"\x5f\x60\x01\x7f" + bytes.fromhex(EVENT[2:]) + b"\x63" + bytes.fromhex(ERROR[2:])
CODE += b"\x7f" + bytes.fromhex(ELEMENTS[2:]) + SOLC


NOTHING = {"read": [], "written": [], "hashed": [], "at": [], "tload": False, "tstore": False}


def outcome(calls):
    root = {"type": "CALL", "to": STRANGER, "input": "0x", "calls": calls}
    return {"callTracer": root, "prestateTracer": {"pre": {}, "post": {}}}


class Node:
    """`SEL` fails with an error as long as slot 0 is empty, then it logs and appends to an array."""

    def __init__(self, event=EVENT, refuses=(), looks_up=True):
        self.event, self.refuses, self.looks_up, self.tried = event, refuses, looks_up, []

    def call_batch(self, calls):
        found = []
        for method, (message, block, options) in calls:
            assert (method, block) == ("debug_traceCall", "0x4")
            overrides, tracer = options["stateOverrides"], options["tracer"]
            assert overrides[message["to"]]["code"]  # the sender makes the calls
            if any(s[2:] in overrides[message["to"]]["code"] for s in self.refuses):
                raise RpcError(method, "tracer timeout")
            filled = dict(overrides[A].get("stateDiff", {}))
            if tracer.startswith("{") and tracer != TRACER:  # which slots hold a text
                assert not filled
                found.append({"texts": [], "formulas": []})
                continue
            self.tried.append((tracer[:14], bool(filled)))
            call = {"type": "CALL", "from": STRANGER, "to": A, "input": SEL}
            if filled:
                call["logs"] = [{"index": "0x0", "address": A, "topics": [self.event]}]
            else:
                call |= {"error": "execution reverted", "output": ERROR}
            if tracer == "prestateTracer" and not self.looks_up:
                raise RpcError(method, "tracer timeout")
            used = {"read": ["0"], "written": ["1", ELEMENTS[2:]] if filled else [], "hashed": []}
            found.append(
                {A: {"storage": {EMPTY: EMPTY}}}
                if tracer == "prestateTracer"
                else [NOTHING, {**NOTHING, **used}]
                if tracer == TRACER
                else outcome([call])
            )
        return found

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


@pytest.fixture
def world(tmp_path, monkeypatch):
    def make(split="dev", selectors=(SEL,), contracts=None):
        db = tmp_path / f"{split}.db"
        db.unlink(missing_ok=True)
        catalog(db, [(A, CODE, 5), (B, b"\x02", 5)], split=split)
        conn = sqlite3.connect(db)
        conn.execute("ALTER TABLE bytecodes ADD COLUMN analysis_json DEFAULT '{}'")
        conn.commit()
        conn.close()
        codes = {keccak_hex(code): code for code in (CODE, b"\x02")}
        made = {s: [Execution(5, A, STRANGER, 0, bytes.fromhex(s[2:]))] for s in selectors}
        calls = {keccak_hex(CODE): made, keccak_hex(b"\x02"): {}}
        made_up = MadeUp(codes, dict.fromkeys(codes, "x"), contracts or {}, calls, 5, {})
        monkeypatch.setattr(called_activity, "make_up_calls", lambda *_, **__: made_up)
        return db

    return make


def stored(db):
    rows = sqlite3.connect(db).execute("SELECT * FROM observed_activity")
    return {codehash: Activity.from_json(raw) for codehash, raw in rows}


def test_what_calls_show_is_stored_for_activity_eval(world, tmp_path):
    db, node = world(), Node()
    stats = trace_activity(db, tmp_path, node)
    assert stats == {"block": 5, "contracts": 2, "active": 1, "functions": 1, "refused": {}}
    seen = stored(db)
    assert seen[keccak_hex(CODE)] == Activity(
        selectors={SEL},
        writers={SEL},
        readers={SEL},
        events={EVENT},
        errors={ERROR},
        values={"0x0", "0x1"},
        stored_values={"0x1"},
        logs={f"{EVENT}:1"},
        stored_at={"values:0x1", f"values:0x1|values:{ELEMENTS}"},
    )
    assert not seen[keccak_hex(b"\x02")]
    # Both rounds are traced twice, and the empty slots are looked up in between.
    assert [filled for _, filled in node.tried] == [False, False, False, True, True]
    report = evaluate_activity(db)
    assert (report["events"]["attainable"], report["events"]["found"]) == (1, 0)
    (failure,) = report["failures"]
    assert (failure["events"], failure["errors"]) == ([EVENT], [ERROR])


class SlowNode(Node):
    """A loop that needs a value in slot 0 takes longer than anybody waits."""

    def call_batch(self, calls):
        if any(options["stateOverrides"][A].get("stateDiff") for _, (_, _, options) in calls):
            raise httpx.ReadTimeout("timed out")
        return super().call_batch(calls)


@pytest.mark.parametrize("steered", [False, True])
def test_a_call_without_an_answer_ends_only_its_function(world, tmp_path, steered):
    """What the calls before it have shown is kept, for this function and for all others."""
    abi = [{"type": "function", "name": "f", "inputs": []}]
    selector = keccak_hex(b"f()")[:10]
    db = world(selectors=(selector,), contracts={keccak_hex(CODE): (B, abi)})
    stats = trace_activity(db, tmp_path, SlowNode(), steered=steered)
    assert stats["refused"] == {"no answer in time": 1}
    seen = stored(db)[keccak_hex(CODE)]
    assert (seen.errors, seen.values, seen.events) == ({ERROR}, {"0x0"}, set())


def test_a_node_that_takes_too_long_for_all_calls_is_no_error(world, tmp_path):
    """It can run them, so nothing is wrong with the node, and nobody saw what the code does."""

    class NoAnswer(Node):
        def call_batch(self, calls):
            self.tried.append(calls)
            raise httpx.ReadTimeout("timed out")

    db, node = world(selectors=(SEL, OTHER)), NoAnswer()
    stats = trace_activity(db, tmp_path, node)
    assert (stats["active"], stats["refused"]) == (0, {"no answer in time": 2})
    assert len(node.tried) == 2, "each function is asked for once"
    assert not any(stored(db).values())


class Shop:
    """`SEL(uint256)` has an error for each argument but one, and another for an answer without a price.

    Otherwise it logs and stores.
    """

    def call_batch(self, requests):
        return [self.run(*params) for _, params in requests]

    def run(self, message, _, options):
        overrides, tracer = options["stateOverrides"], options["tracer"]
        calls, used, compared, asked = [], [NOTHING], [], []
        for _, _, data in run_driver(bytes.fromhex(overrides[message["to"]]["code"][2:]), 1, 1):
            argument = int(data[4:].hex(), 16)
            compared.append([1, "EQ", f"{argument:x}", "4d", 1, 0])
            call = {"type": "CALL", "from": STRANGER, "to": A, "input": "0x" + data.hex()}
            used.append(NOTHING)
            calls.append(call | {"error": "execution reverted", "output": ERROR})
            if argument != 0x4D:
                continue
            asked, price = [[B, THIRD]], b""  # nobody is there on the chain
            if code := bytes.fromhex(overrides.get(B, {}).get("code", "0x")[2:]):
                price = run_stand_in(code, bytes.fromhex(THIRD[2:]), set())[1]
            used.append(NOTHING)
            question = {"type": "STATICCALL", "from": A, "to": B, "input": THIRD}
            calls[-1] |= {"output": NO_PRICE, "calls": [question | {"output": "0x" + price.hex()}]}
            log = {"index": "0x0", "address": A, "topics": [EVENT]}
            if price:
                calls[-1] = call | {"calls": calls[-1]["calls"], "logs": [log]}
                used[-2] = NOTHING | {"written": ["1"]}
        if tracer == "prestateTracer":
            return {A: {"storage": {}}}
        if tracer == TRACER:
            return used
        if tracer.startswith("{"):
            return {"compared": compared, "asked": asked, "texts": [], "formulas": []}
        return outcome(calls)


ARGUMENTS = [shape({"type": "uint256"})]


def test_steered_calls_show_what_is_behind_conditions():
    calls = [Execution(5, A, STRANGER, 0, bytes.fromhex(SEL[2:]) + bytes(32))]
    plain, refusal = observe_calls(Shop(), calls, CODE)
    assert (plain, refusal) == (Activity(errors={ERROR}), None)
    steered, refusal = observe_calls(Shop(), calls, CODE, ARGUMENTS)
    assert refusal is None
    assert steered == Activity(
        selectors={SEL},
        writers={SEL},
        readers={SEL},
        events={EVENT},
        # The second one only if the one who is asked says nothing at all.
        errors={ERROR, NO_PRICE},
        values={"0x1"},
        stored_values={"0x1"},
        logs={f"{EVENT}:1"},
        stored_at={"values:0x1"},
        made={"STATICCALL"},
    )


def test_the_interface_says_how_to_steer(world, tmp_path, monkeypatch):
    name = f"unresolved_{SEL[2:]}"
    abi = [{"type": "function", "name": name, "inputs": [{"type": "uint256"}], "outputs": []}]
    for mutability in ("payable", "nonpayable"):
        db = world(
            contracts={keccak_hex(CODE): (A, [{**abi[0], "stateMutability": mutability}], CODE)}
        )
        steered = []
        monkeypatch.setattr(
            called_activity,
            "steer",
            lambda *given, is_payable, to=steered: to.append((given[2], is_payable)) or [],
        )
        trace_activity(db, tmp_path, Node())
        assert not steered
        trace_activity(db, tmp_path, Node(), steered=True)
        assert steered == [(ARGUMENTS, mutability == "payable")]


def test_another_run_adds_to_what_is_known(world, tmp_path):
    db, other = world(), "0x" + "e8" * 32
    trace_activity(db, tmp_path, Node())
    trace_activity(db, tmp_path, Node(event=other))
    assert stored(db)[keccak_hex(CODE)].events == {EVENT, other}


def test_what_was_seen_counts_although_the_second_round_is_refused(world, tmp_path):
    db = world()
    stats = trace_activity(db, tmp_path, Node(looks_up=False))
    assert (stats["active"], stats["refused"]) == (1, {"no error code": 1})
    assert (stored(db)[keccak_hex(CODE)].errors, stored(db)[keccak_hex(CODE)].events) == (
        {ERROR},
        set(),
    )


def test_an_index_does_not_make_an_element_a_variable(world, tmp_path):
    """Slot 0 with one call and slot 1 with the next, read by the same instruction: `list[i]`."""

    class Indexing(Node):
        also = ()

        def call_batch(self, calls):
            found = super().call_batch(calls)
            for trace in found:
                if isinstance(trace, list):
                    outer, own = trace
                    own["written"] = own["written"][:1]  # not what the array at slot 1 holds
                    slot = "1" if own["written"] else "0"
                    # Whoever calls has an instruction that accesses slot 1 alone, in its own storage.
                    trace[:] = [
                        outer | {"at": [[7, ["1"]]]},
                        own | {"at": [[9, [slot]], *self.also]},
                    ]
            return found

    db = world()
    trace_activity(db, tmp_path, Indexing())
    seen = stored(db)[keccak_hex(CODE)]
    assert (seen.values, seen.stored_values) == ({"0x0"}, set())
    assert seen.writers == {SEL}, "it still writes"

    class Both(Indexing):
        also = ([12, ["1"]],)  # `list[1]` or another variable, which the code names

    trace_activity(db, tmp_path, Both())
    seen = stored(db)[keccak_hex(CODE)]
    assert (seen.values, seen.stored_values) == ({"0x0", "0x1"}, {"0x1"})


def test_calls_that_did_not_finish_are_repeated_with_filled_slots(world, tmp_path):
    db = world()

    class OutOfGas(Node):
        def call_batch(self, calls):
            found = super().call_batch(calls)
            for trace in found:
                if isinstance(trace, dict) and "callTracer" in trace:
                    trace["callTracer"]["error"] = "out of gas"
            return found

    node = OutOfGas()
    stats = trace_activity(db, tmp_path, node)
    assert [filled for _, filled in node.tried] == [False, False, False, True, True]
    assert stats["refused"] == {"calls did not finish": 1}
    seen = stored(db)[keccak_hex(CODE)]
    assert (seen.errors, seen.events) == ({ERROR}, {EVENT}), "what ran before that counts"


def test_refused_calls_are_counted(world, tmp_path):
    db = world(selectors=(SEL, OTHER))
    stats = trace_activity(db, tmp_path, Node(refuses=[OTHER]))
    assert (stats["functions"], stats["refused"]) == (2, {"no error code": 1})
    assert stored(db)[keccak_hex(CODE)].events == {EVENT}


def test_a_node_that_runs_nothing_is_an_error(world, tmp_path):
    db = world()
    with pytest.raises(ValueError, match="could not run any call"):
        trace_activity(db, tmp_path, Node(refuses=[SEL]))
    with pytest.raises(sqlite3.OperationalError):
        stored(db)  # nothing is stored that looks like a result


def test_no_function_to_call_is_an_error(world, tmp_path):
    # As with a solc that refuses the pragma of every skeleton.
    with pytest.raises(ValueError, match="--solc"):
        trace_activity(world(selectors=()), tmp_path, Node())


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_the_command_prints_counts_only(world, tmp_path, monkeypatch, capsys, split):
    db = world(split)
    monkeypatch.setenv("EVM_ATLAS_BIN", str(write_exe(tmp_path / "evm-atlas", "")))
    monkeypatch.setattr(cli, "ArchiveRpcClient", lambda url: Node())
    assert cli.main(["trace-activity", "--db", str(db)]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["active"] == 1
    assert not any(text in out + err for text in (A[2:], SEL[2:], EVENT[2:], keccak_hex(CODE)[2:]))


def test_a_missing_catalog_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        trace_activity(tmp_path / "typo.db", tmp_path, Node())
    assert not (tmp_path / "typo.db").exists()


def test_a_contract_that_was_given_as_the_token_does_not_get_its_functions(world, tmp_path):
    """`token.balanceOf(this)` with the contract as `token` ends in the fallback of the contract."""
    db, passed_on = world(), {"type": "DELEGATECALL", "from": A, "to": B, "input": THIRD}

    class Calling(Node):
        def call_batch(self, calls):
            found = super().call_batch(calls)
            for trace in found:
                root = trace.get("callTracer", {}) if isinstance(trace, dict) else {}
                for call in root.get("calls", ()):
                    call["calls"] = [
                        {"type": "CALL", "from": A, "to": A, "input": OTHER, "value": "0x1"},
                        # Its fallback can also pass the call on.
                        {"type": "CALL", "from": A, "to": A, "input": THIRD, "calls": [passed_on]},
                        {
                            "type": "CALL",
                            "from": A,
                            "to": A,
                            "input": SEL,
                            "logs": call.pop("logs", []),
                        },
                    ]
            for trace in found:  # one entry for each frame, in the same order
                if isinstance(trace, list):
                    trace += [
                        trace[0] | {"written": ["1"]},
                        trace[0],
                        trace[0],
                        trace[0] | {"read": ["0"]},
                    ]
            return found

    trace_activity(db, tmp_path, Calling())
    seen = stored(db)[keccak_hex(CODE)]
    assert (seen.selectors, seen.writers, seen.readers) == ({SEL}, {SEL}, {SEL})
    assert not seen.paid and not seen.forwarded
    # What its code did there it can do.
    assert seen.events == {EVENT} and "0x1" in seen.stored_values
