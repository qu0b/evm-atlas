"""Offline tests for running emitted bodies next to the original code."""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess

import httpx
import pytest
from test_flow_truth import SOLC, A, B, catalog, frame
from test_split import EMIT_IN_PAIRS, write_exe

from evm_atlas import behavior_truth, cli, compile_rate
from evm_atlas.abi_calls import forwarder
from evm_atlas.behavior_truth import (
    Body,
    Execution,
    Outcome,
    Refusal,
    Skeleton,
    evaluate_behavior,
    evm_version,
    executions_in,
    functions_in,
    judge,
    judge_writes,
    outcome_of,
    outcomes_of,
    place,
    take_turns,
)
from evm_atlas.compile_rate import Compiled, EmitError, compile_skeleton
from evm_atlas.rpc import RpcError
from evm_atlas.split import instructions, keccak_hex, strip_cbor_metadata

SEL, OTHER = "0x11223344", "0x55667788"
EOA, C = "0x" + "ee" * 20, "0x" + "cc" * 20
ONE = "0x" + "1".zfill(64)


def test_a_call_keeps_the_storage_sender_and_value_that_the_code_saw():
    deepest = frame(to=C, data=SEL, kind="DELEGATECALL", **{"from": B})
    library = frame(to=B, data=SEL, kind="DELEGATECALL", calls=[deepest], **{"from": A})
    static = frame(to=C, data=SEL, kind="STATICCALL", **{"from": A})
    old = frame(to=C, data=SEL, kind="CALLCODE", value="0x7", **{"from": A})
    other = [frame(to=B, data=SEL, kind="CREATE"), frame(to=B, data="0x1122"), frame(to=EOA)]
    calls = [library, static, old, *other]
    root = frame(data=SEL, value="0x5", calls=calls, **{"from": EOA.upper().replace("X", "x")})
    data = bytes.fromhex(SEL[2:])
    assert list(executions_in(root, {A: "a", B: "b", C: "c"}, 9)) == [
        ("a", Execution(9, A, EOA, 5, data)),
        ("b", Execution(9, A, EOA, 5, data)),
        ("c", Execution(9, A, EOA, 5, data)),
        ("c", Execution(9, C, A, 0, data)),
        ("c", Execution(9, A, A, 7, data)),
    ]


@pytest.mark.parametrize(
    ("block", "name"),
    [
        (0, "homestead"),
        (12_964_999, "berlin"),
        (12_965_000, "london"),
        (17_034_869, "paris"),
        (17_034_870, "shanghai"),
        (30_000_000, "cancun"),
    ],
)
def test_code_is_compiled_for_the_evm_of_its_block(block, name):
    assert evm_version(block) == name


def test_the_compiler_gets_the_evm_version_and_returns_code_and_tree(tmp_path):
    output = {
        "contracts": {"emitted.sol": {"C": {"evm": {"deployedBytecode": {"object": "5b00"}}}}},
        "sources": {"emitted.sol": {"ast": {"nodes": []}}},
    }
    solc = write_exe(
        tmp_path / "solc",
        f"import sys; open({str(tmp_path / 'in')!r}, 'w').write(sys.stdin.read())\n"
        f"print({json.dumps(output)!r})",
    )
    outputs = ("ast", "evm.deployedBytecode.object")
    compiled = compile_skeleton(str(solc), "contract C {}", outputs, "paris", "debug")
    assert (compiled.error, compiled.runtime, compiled.ast) == (None, b"\x5b\x00", {"nodes": []})
    settings = json.loads((tmp_path / "in").read_text())["settings"]
    assert settings["evmVersion"] == "paris"
    assert settings["debug"] == {"revertStrings": "debug"}
    assert settings["outputSelection"] == {"*": {"*": ["evm.deployedBytecode.object"], "": ["ast"]}}


def function(name, selector, statements=0, kind="FunctionDefinition", statement=None):
    body = {"statements": [statement or {}] * statements}
    return {"nodeType": kind, "name": name, "functionSelector": selector[2:], "body": body}


def tree(*functions):
    return {"nodes": [{"nodeType": "PragmaDirective"}, {"nodes": [*functions, {"name": "x"}]}]}


def test_bodies_are_found_by_the_selector_of_the_original():
    getter = {"nodeType": "VariableDeclaration", "name": "owner", "functionSelector": "00000003"}
    ast = tree(
        function("transfer", "0x00000001", 1),
        function("unresolved_11223344", "0x00000002"),
        getter,
        function("isOpen", "0x00000004", 1, statement={"nodeType": "IfStatement"}),
    )
    assert functions_in(ast) == {
        "0x00000001": ("0x00000001", True, False, False),
        SEL: ("0x00000002", False, False, False),
        "0x00000003": ("0x00000003", True, False, False),
        "0x00000004": ("0x00000004", True, True, False),
    }


@pytest.mark.skipif(not shutil.which("solc"), reason="needs solc")
def test_a_real_compiler_shows_bodies_with_and_without_code():
    source = """// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.0;
contract C {
    uint256 public total;
    function unresolved_11223344() external { /* empty */ }
    function one() external pure returns (uint256) { return 1; }
    function isLarge() external view returns (bool) { return total >= 5; }
}"""
    parsed = compile_skeleton("solc", source, ("ast", "abi"), "london")
    if parsed.error:
        pytest.skip(f"solc does not take this source: {parsed.error}")
    functions = functions_in(parsed.ast)
    assert functions[SEL] == (keccak_hex(b"unresolved_11223344()")[:10], False, False, False)
    names = (b"total()", b"one()", b"isLarge()")
    assert {name: functions[keccak_hex(name)[:10]][1:] for name in names} == {
        b"total()": (True, False, False),
        b"one()": (True, False, False),
        b"isLarge()": (True, True, False),
    }
    assert parsed.runtime == b""
    outputs = ("ast", "evm.deployedBytecode.object")
    compiled = compile_skeleton("solc", source, outputs, "london")
    assert compiled.ast == parsed.ast
    assert 0x5F not in {op for op, _ in instructions(strip_cbor_metadata(compiled.runtime))}


@pytest.mark.skipif(not shutil.which("solc"), reason="needs solc")
def test_bodies_that_write_are_those_that_solc_would_not_call_view():
    source = """// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.0;
contract C {
    event E(uint256);
    struct S { uint128 a; uint128 b; }
    uint256 total; uint256 other; bool open; S pair; uint256[] list;
    mapping(address => mapping(uint256 => S)) deep;
    function w_assign() external { total = 5; }
    function w_add(uint256 x) external { total += x; }
    function w_count() external { total++; }
    function w_down() external { --total; }
    function w_delete() external { delete deep[msg.sender][1]; }
    function w_deep(uint128 x) external { deep[msg.sender][total].b = x; }
    function w_member() external { pair.a = 1; }
    function w_both() external { (total, other) = (other, total); }
    function w_second() external { uint256 x; (x, other) = (other, total); }
    function w_event(uint256 x) external { emit E(x); }
    function w_late(uint256 x) external { if (x > 5) { return; } while (x < 3) { x++; other = x; } }
    function w_helper(uint256 x) external { require(x > 1); store(x, 2); }
    function w_paid() external payable { pay(); }
    function w_push(uint256 x) external { list.push(x); }
    function w_asks(address x) external { C(x).w_assign(); }
    function w_sends(address payable x) external { x.transfer(1); }
    function w_calls(address x) external { (bool ok, ) = x.call(""); require(ok); }
    function r_asks(address x) external returns (uint256) { return C(x).v_total(); }
    function r_calls(address x) external { (bool ok, ) = x.staticcall(""); require(ok); }
    function v_total() external view returns (uint256) { return list.length + total; }
    function r_local(uint256 x) external returns (uint256) { uint256 y = x; y += 1; y++; return y; }
    function r_memory(uint256 x) external returns (uint256) { S memory s; s.b = 1; return s.b + x; }
    function r_array() external returns (uint256) { uint256[2] memory s; s[1] = total; return s[1]; }
    function r_result() external returns (uint256 r) { r = total; delete r; }
    function r_helper(uint256 x) external returns (uint256) { return load(x); }
    function r_compare() external returns (bool) { return total == other && !open; }
    function r_refuse() external { require(msg.sender == address(uint160(total)), "no"); }
    function store(uint256 slot, uint256 x) private { assembly { sstore(slot, x) } }
    function load(uint256 slot) private view returns (uint256 x) { assembly { x := sload(slot) } }
    function pay() private { total = msg.value; }
}"""
    compiled = compile_skeleton("solc", source, ("ast", "abi"))
    if compiled.error:
        pytest.skip(f"solc does not take this source: {compiled.error}")
    names = {body: name for name, body in _selectors(compiled.ast).items()}
    found = {names[selector]: body.writes for selector, body in functions_in(compiled.ast).items()}
    assert len(found) == 27
    assert {name for name, writes in found.items() if writes} == {n for n in found if n[0] == "w"}
    # The second opinion: solc warns about each function that only reads.
    output = json.loads(
        subprocess.run(
            ["solc", "--standard-json"],
            input=json.dumps(
                {
                    "language": "Solidity",
                    "sources": {"a.sol": {"content": source}},
                    "settings": {"outputSelection": {"*": {"*": ["abi"]}}},
                }
            ),
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )
    readers = {
        source.encode()[error["sourceLocation"]["start"] :].split(b"(")[0].split()[-1].decode()
        for error in output["errors"]
        if error["errorCode"] == "2018"
    }
    assert readers | {"v_total"} == {name for name, writes in found.items() if not writes}


def _selectors(ast):
    return {
        node["name"]: "0x" + node["functionSelector"]
        for contract in ast["nodes"]
        for node in contract.get("nodes", ())
        if "functionSelector" in node
    }


def result(output=None, logs=(), pre=None, post=None, **root):
    """What the node returns for one traced call."""
    root = {"type": "CALL", "logs": list(logs), **root}
    if output is not None:
        root["output"] = output
    state = {"pre": pre or {}, "post": {EOA: {"nonce": 1}, **(post or {})}}
    return {"callTracer": root, "prestateTracer": state}


def log(index, address=A):
    return {"index": hex(index), "address": address, "topics": [ONE], "data": "0x"}


def test_everything_that_others_can_notice_is_compared():
    base = outcome_of(result(ONE), EOA)
    assert base == Outcome(True, ONE, [], {})  # the nonce counts the call itself
    different = [
        result(ONE, error="execution reverted"),
        result("0x" + "2".zfill(64)),
        result("0x"),
        result(ONE, [log(0)]),
        result(ONE, post={A: {"storage": {ONE: ONE}}}),
        result(ONE, pre={A: {"storage": {ONE: ONE}, "code": "0x00"}}),  # set to zero
        result(ONE, post={A: {"balance": "0x1"}}),
        result(ONE, post={EOA: {"nonce": 1, "balance": "0x1"}}),
    ]
    assert all(outcome_of(other, EOA) != base for other in different)
    # The replaced code shows up in the state of changed accounts, and is no change.
    change = {A: {"balance": "0x1"}}
    original, skeleton = ({A: {"code": code, "balance": "0x2"}} for code in ("0x01", "0x02"))
    assert outcome_of(result(ONE, pre=original, post=change), EOA) == outcome_of(
        result(ONE, pre=skeleton, post=change), EOA
    )


def test_looking_at_an_address_that_nobody_has_changes_nothing():
    nothing = {"codeHash": "0x" + "0" * 64}
    looked_at = result("0x", post={B: nothing})
    assert outcome_of(looked_at, EOA).changes == {}
    assert outcome_of(looked_at, EOA).is_idle
    # Unlike a payment to it, a contract that is made there, or one that is gone afterwards.
    assert outcome_of(result("0x", post={B: {"balance": "0x1"}}), EOA).changes
    assert outcome_of(result("0x", post={B: {"codeHash": ONE}}), EOA).changes
    assert outcome_of(result("0x", pre={B: {"balance": "0x1"}}, post={B: nothing}), EOA).changes


def test_logs_are_compared_in_the_order_they_were_written():
    inner = {"type": "CALL", "logs": [log(1, B)]}
    nested = result(ONE, [log(0), log(2)], calls=[inner])
    assert [entry[0] for entry in outcome_of(nested, EOA).logs] == [A, B, A]


def test_a_failed_call_changes_nothing_whatever_the_tracer_lists():
    touched = {A: {"balance": "0x0"}}
    failed = {"error": "execution reverted"}
    assert outcome_of(result("0x", post=touched, **failed), EOA).changes == {}
    assert outcome_of(result("0x", post=touched), EOA).changes != {}

    def driven(*calls):
        return outcomes_of(result(post=touched, calls=list(calls)), len(calls))

    done, reverted = {"type": "CALL"}, {"type": "CALL", **failed}
    assert [o.changes for o in driven(reverted, reverted)] == [{}, {}]
    # Changes of the first call are only seen after the last one, also if that fails.
    assert [bool(o.changes) for o in driven(done, reverted)] == [False, True]
    assert [bool(o.changes) for o in driven(reverted, done)] == [False, True]


def outcome(output="0x", ok=True, logs=(), changes=None):
    return Outcome(ok, output, list(logs), changes or {})


def test_equal_outcomes_only_count_if_an_empty_body_would_differ():
    zeros = "0x" + "0" * 64
    idle = [outcome(), outcome(zeros), outcome(ok=False)]
    busy = [
        outcome(ONE),
        outcome(logs=[1]),
        outcome(changes={A: 1}),
        outcome("0x08c379a0", ok=False),
        outcome(zeros, ok=False),
    ]
    assert [o.is_idle for o in idle + busy] == [True] * 3 + [False] * 5
    assert judge([[o, o] for o in idle]) == "idle"
    assert judge([[idle[0], idle[0]], [busy[0], busy[0]]]) == "same"
    assert judge([[busy[0], busy[0]], [idle[0], busy[1]]]) == "wrong"
    assert judge([Refusal("x"), [busy[0], busy[0]]]) == "same"
    assert judge([Refusal("x")]) == "not_replayed"


def test_a_body_that_writes_is_right_only_if_a_write_was_seen():
    refused, zeros = outcome("0x08c379a0", ok=False), outcome()
    returned = outcome(ONE)
    # Ether that a caller sends moves whatever the body does.
    paid = outcome(ONE, changes={A: [{}, {"balance": "0x1"}], EOA: [{}, {"balance": "0x0"}]})
    unseen = [refused, zeros, returned, paid]
    assert [o.shows_writes for o in unseen] == [False] * 4
    assert judge_writes([o, o] for o in unseen) == "unseen"
    seen = [
        outcome(logs=[1]),
        outcome(changes={A: [{}, {"storage": {ONE: ONE}}]}),
        outcome(changes={A: [{ONE: ONE}, {}]}),  # a slot that is set to zero
    ]
    for one in seen:
        assert one.shows_writes
        assert judge_writes([[refused, refused], [one, one]]) == "same"
        assert judge_writes([[one, one], [refused, zeros]]) == "wrong"
        assert judge_writes([[zeros, one]]) == "wrong"
    assert judge_writes([Refusal("x")]) == "not_replayed"


def test_functions_that_write_and_others_take_turns():
    writer, reader = Body("", True, writes=True), Body("", True)
    order = [(reader, "a", []), (reader, "b", []), (reader, "c", []), (writer, "d", [])]
    order += [(writer, "e", []), (Body(), "empty", [])]
    # An empty body is not run, so it takes no turn from the ones behind it.
    for functions in (order, [order[-1], *order[:-1]]):
        turns = [selector for _, selector, _ in take_turns(functions)]
        assert [t for t in turns if t != "empty"] == ["d", "a", "e", "b", "c"]
        assert len(turns) == 6


def front(called, own):
    return forwarder(called, own, behavior_truth._SKELETON, behavior_truth._ORIGINAL)


def code_at(overrides, account):
    """The code that runs a call to the function under test: that of the skeleton, if there is one."""
    return overrides.get(behavior_truth._SKELETON, overrides[account])["code"]


def steering_trace(options):
    """What the tracers of `replay_steered` find if the code compares nothing, or None for others."""
    if options["tracer"] == "prestateTracer":
        return {}
    if options["tracer"].startswith("{"):
        return {"compared": [], "asked": [], "texts": [], "formulas": []}
    return None


class Node:
    """Runs `code -> selector -> result`, and refuses calls to selectors that it does not know.

    `renamed` are the functions of the skeleton that have another selector there.
    """

    def __init__(self, blocks, results, renamed=(), refusal=None):
        self.renamed = dict(renamed)
        self.refusal = refusal or RpcError("debug_traceCall", "tracer timeout")
        self.blocks, self.results, self.requests = blocks, results, []

    def call(self, method, params):
        assert method == "debug_traceBlockByNumber"
        return [{"result": root} for root in self.blocks[int(params[0], 16)]] + [{"error": "x"}]

    def call_batch(self, calls):
        self.requests += calls
        found = []
        for method, (message, block, options) in calls:
            assert (method, block) == ("debug_traceCall", "0x4")
            overrides = options["stateOverrides"]
            called, code = message["data"][:10], code_at(overrides, message["to"])
            if behavior_truth._SKELETON in overrides:
                expected = front(called, self.renamed.get(called, called))
                assert overrides[message["to"]]["code"] == "0x" + expected.hex()
                assert overrides[behavior_truth._ORIGINAL]["code"] in self.results
            if called not in self.results[code]:
                raise self.refusal
            found.append(self.results[code][called])
        return found

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


@pytest.mark.parametrize(
    ("split", "refusal", "reason"),
    [
        ("dev", None, "no error code"),
        ("holdout", None, "no error code"),
        # One long loop must not cost the verdicts about all other functions.
        ("dev", httpx.ReadTimeout("timed out"), "no answer in time"),
    ],
)
def test_bodies_are_judged_by_real_calls(tmp_path, monkeypatch, capsys, split, refusal, reason):
    monkeypatch.setattr(behavior_truth, "_BYZANTIUM", 0)  # this node runs any code in block 5
    db = tmp_path / "active.db"
    catalog(db, [(A, b"\x01" + SOLC, 5), (B, b"\x02", 5)], split=split)
    selectors = [SEL, OTHER, "0x00000001", "0x00000002", "0x00000003", "0x00000009"]
    calls = [frame(data=s + "00" * 32, **{"from": EOA}) for s in selectors]
    calls.append(frame(to=B, data=SEL, **{"from": A}))
    original = "0x01" + SOLC.hex()
    node = Node(
        {5: calls},
        {
            original: {
                SEL: result(ONE),
                OTHER: result(ONE, [log(0)]),
                "0x00000001": result("0x" + "0" * 64),
            },
            "0xaa": {
                SEL: result(ONE),
                OTHER: result(ONE),
                "0x00000001": result("0x" + "0" * 64),
            },
        },
        {SEL: "0xabcdef01"},
        refusal,
    )
    logged = {"typeDescriptions": {"typeIdentifier": "t_function_event_nonpayable$__$returns$__$"}}
    event = {"eventCall": {"nodeType": "FunctionCall", "expression": logged}}
    ast = tree(
        function("unresolved_11223344", "0xabcdef01", 1),
        function("f", OTHER, 1, statement={"nodeType": "IfStatement"}),
        # The original returns zero, so that nobody can say whether this event is right.
        function("f1", "0x00000001", 1, statement=event),
        function("f2", "0x00000002", 1),
        function("empty", "0x00000003"),
    )
    monkeypatch.setenv("EVM_ATLAS_BIN", str(write_exe(tmp_path / "evm-atlas", "print('source')")))
    monkeypatch.setattr(cli, "ArchiveRpcClient", lambda url: node)
    compiled = []

    def compile_one(solc, _, outputs, version, strings):
        assert strings is None
        compiled.append((solc, "evm.deployedBytecode.object" in outputs, version))
        abi = [{"type": "function", "name": f"unresolved_{s[2:]}", "inputs": []} for s in selectors]
        if len(compiled) > 2:
            return Compiled("Bad")
        return Compiled(None, abi=abi, runtime=b"\xaa", ast=ast)

    monkeypatch.setattr(behavior_truth, "compile_skeleton", compile_one)
    command = ["behavior-eval", "--db", str(db), "--solc", "mysolc", "--jobs", "1", "--no-sigs"]
    assert cli.main(command) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    # The second contract does not compile, so no code is generated for it.
    old = evm_version(4)
    assert compiled == [("mysolc", False, old), ("mysolc", True, old), ("mysolc", False, old)]
    strata = report.pop("by_stratum")
    failures = report.pop("failures", [])
    not_compiled = report.pop("not_compiled", None)
    unseen = [{"codehash": keccak_hex(b"\x01" + SOLC), "selector": "0x00000001"}]
    assert report.pop("unseen_writes", None) == (unseen if split == "dev" else None)
    assert report.pop("misfits", None) == ([] if split == "dev" else None)
    # Calls that were really made are not changed.
    nothing = dict.fromkeys(("same", "refuses", "accepts", "differs"), 0)
    assert report.pop("malformed") == {"dirty": nothing, "short": nothing}
    assert report.pop("malformed_failures", None) == ([] if split == "dev" else None)
    assert report == {
        "contracts": 2,
        "failed": 1,
        "functions": 5,  # 0x00000009 is not declared
        "same": 1,
        "wrong": 1,
        "idle": 1,
        "not_replayed": 1,
        "not_chosen": 0,
        "misfit": 0,
        "empty": 1,
        "precision": 0.5,
        "coverage": 0.2,
        "have_body": 0.8,
        "conditional": {"same": 0, "wrong": 1, "idle": 0, "not_replayed": 0},
        "writing": {"same": 0, "wrong": 0, "unseen": 1, "not_replayed": 0},
        "calling": {"same": 0, "wrong": 0},
        "called_back": {"same": 0, "wrong": 0, "unseen": 0},
        "doubled": {"same": 0, "wrong": 0, "idle": 0, "not_replayed": 0},
        "moved": {"same": 0, "wrong": 0, "idle": 0, "not_replayed": 0},
        "unused_bits": {"same": 0, "wrong": 0, "idle": 0, "not_replayed": 0},
        "asked_again": {"same": 0, "wrong": 0, "idle": 0, "not_replayed": 0},
        "failing": {"same": 0, "wrong": 0, "idle": 0, "not_replayed": 0},
        "static": {"same": 0, "wrong": 0, "idle": 0, "not_replayed": 0},
        "calls": {"replayed": 3, "refused": {reason: 1}},
        **({"blind": True} if split == "holdout" else {}),
    }
    assert sum(s["contracts"] for s in strata.values()) == 2
    assert not_compiled == ({keccak_hex(b"\x02"): "Bad"} if split == "dev" else None)
    if split == "dev":
        assert [(f["codehash"], f["selector"]) for f in failures] == [
            (keccak_hex(b"\x01" + SOLC), OTHER)
        ]
    else:
        assert SEL not in out and OTHER not in out and keccak_hex(b"\x01" + SOLC) not in out
    # Both codes get the same call on the state in front of the block.
    (_, first), (_, second) = node.requests[:2]
    assert first[0] == {
        "from": EOA,
        "to": A,
        "value": "0x0",
        "data": first[0]["data"],
    }
    assert first[0]["data"][10:] == second[0]["data"][10:] == "00" * 32


def encoded(*words, tail=b""):
    return b"".join(word.to_bytes(32, "big") for word in words) + tail


PACKED = encoded(0x1133 << 96) + b"\x05" * 32
GOOD = encoded(32, 1, tail=b"\x07".ljust(32, b"\0"))
DID, REFUSED = outcome(ONE), outcome(ok=False)


@pytest.mark.parametrize(
    ("data", "original", "skeleton", "misfit"),
    [
        (PACKED, DID, REFUSED, True),
        (PACKED, outcome("0x08c379a0", ok=False), REFUSED, True),
        # The data can be read as declared, so the body is wrong.
        (GOOD, DID, REFUSED, False),
        (GOOD + b"\x01", DID, REFUSED, False),
        # The skeleton took the call, or refused it for a reason of its own.
        (PACKED, DID, outcome(), False),
        (PACKED, DID, outcome("0x08c379a0", ok=False), False),
        (PACKED, REFUSED, REFUSED, False),
    ],
)
def test_data_that_is_not_what_the_skeleton_declares(data, original, skeleton, misfit):
    call = Execution(5, A, EOA, 0, bytes.fromhex(SEL[2:]) + data)
    shapes = [("bytes", None, None)]
    assert behavior_truth.is_misfit(shapes, call, [original, skeleton]) == misfit
    assert not behavior_truth.is_misfit(shapes, call, Refusal("x"))


@pytest.mark.parametrize(
    ("sent", "answers", "verdict"),
    [
        ([PACKED], [""], "misfit"),
        ([PACKED, GOOD], ["", ONE], "same"),
        ([PACKED, GOOD], [""] * 2, "wrong"),
    ],
)
def test_a_function_is_judged_by_the_calls_that_fit(tmp_path, monkeypatch, sent, answers, verdict):
    monkeypatch.setattr(behavior_truth, "_BYZANTIUM", 0)
    calls = [frame(data=SEL + data.hex(), **{"from": EOA}) for data in sent]
    db = catalog(tmp_path / "active.db", [(A, b"\x01" + SOLC, 5)])

    class ByData(Node):
        def call_batch(self, batch):
            found = []
            for _, (message, _, options) in batch:
                overrides = options["stateOverrides"]
                answer = ONE
                if code_at(overrides, message["to"]) == "0xaa":
                    answer = answers[[SEL + data.hex() for data in sent].index(message["data"])]
                found.append(result(answer) if answer else result(error="execution reverted"))
            return found

    name, inputs = "unresolved_" + SEL[2:], [{"type": "bytes", "name": ""}]
    abi = [{"type": "function", "name": name, "inputs": inputs}]
    ast = tree(function(name, "0xabcdef01", 1))
    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    compiled = Compiled(None, abi=abi, runtime=b"\xaa", ast=ast)
    monkeypatch.setattr(behavior_truth, "compile_skeleton", lambda *_: compiled)
    report = evaluate_behavior(db, tmp_path, ByData({5: calls}, {}), no_sigs=True)
    assert {k: report[k] for k in ("same", "wrong", "misfit")} == {
        k: int(k == verdict) for k in ("same", "wrong", "misfit")
    }
    assert report["precision"] == {"same": 1.0, "wrong": 0.0, "misfit": None}[verdict]
    assert report["misfits"] == [{"codehash": keccak_hex(b"\x01" + SOLC), "selector": SEL}]


@pytest.mark.parametrize("statements", [0, 1])
def test_an_engine_without_any_body_gets_no_score(tmp_path, monkeypatch, statements):
    # Its report would say that nothing is wrong.
    monkeypatch.setattr(behavior_truth, "_BYZANTIUM", 0)
    calls = [frame(data=SEL), frame(data=OTHER)]
    db = catalog(tmp_path / "active.db", [(A, b"\x01" + SOLC, 5)])
    ast = tree(function("f", SEL), function("g", OTHER, statements))
    compiled = Compiled(None, abi=[], runtime=b"\xaa", ast=ast)
    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    monkeypatch.setattr(behavior_truth, "compile_skeleton", lambda *_: compiled)
    node = Node({5: calls}, dict.fromkeys(("0x01" + SOLC.hex(), "0xaa"), {OTHER: result(ONE)}))
    if statements:
        report = evaluate_behavior(db, tmp_path, node, no_sigs=True)
        assert (report["empty"], report["wrong"]) == (1, 0)
    else:
        with pytest.raises(ValueError, match="none of 2 functions has a body"):
            evaluate_behavior(db, tmp_path, node, no_sigs=True)


@pytest.mark.parametrize(
    "engine, outcome", [("time.sleep(60)", "EmitTimeout"), ("raise SystemExit(1)", "EmitFailed")]
)
def test_a_contract_without_a_skeleton_is_named(tmp_path, monkeypatch, engine, outcome):
    db = tmp_path / "active.db"
    catalog(db, [(B, b"\x02", 5)])
    monkeypatch.setattr(compile_rate, "_EMIT_TIMEOUT_SECONDS", 1.0)
    engine = write_exe(tmp_path / "evm-atlas", f"import time\n{engine}")
    report = evaluate_behavior(db, engine, Node({5: [frame(to=B, data=SEL)]}, {}))
    assert (report["contracts"], report["failed"]) == (1, 1)
    assert report["not_compiled"] == {keccak_hex(b"\x02"): outcome}


def test_skeletons_with_names_are_emitted_at_the_same_time(tmp_path, monkeypatch):
    db = tmp_path / "active.db"
    catalog(db, [(A, b"\x01" + SOLC, 5), (B, b"\x02", 5)])
    engine = write_exe(tmp_path / "evm-atlas", EMIT_IN_PAIRS)
    compiled = Compiled(None, abi=[], runtime=b"\xaa", ast=tree(function("f", SEL, 1)))
    monkeypatch.setattr(behavior_truth, "compile_skeleton", lambda *_: compiled)
    monkeypatch.setattr(behavior_truth, "_BYZANTIUM", 0)  # this node runs any code in block 5
    calls = [frame(data=SEL), frame(to=B, data=SEL)]
    codes = ("0x01" + SOLC.hex(), "0x02", "0xaa")
    node = Node({5: calls}, dict.fromkeys(codes, {SEL: result(ONE)}))
    report = evaluate_behavior(db, engine, node, jobs=2)
    assert (report["contracts"], report["failed"], report["same"]) == (2, 0, 2)


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_calls_to_unverified_contracts_come_from_the_skeleton(tmp_path, monkeypatch, split):
    db = tmp_path / "created.db"
    codes = {A: b"\x01" + SOLC, B: b"\x02", EOA: b"\x03"}
    catalog(db, [(address, code, 5) for address, code in codes.items()], split=split)
    conn = sqlite3.connect(db)
    conn.execute("UPDATE addresses SET source = 'created'")
    conn.execute(
        "CREATE TABLE verified_ground_truth"
        " (codehash, abi_json, compiler_version, compiler, sources_json)"
    )
    conn.commit()
    conn.close()

    def emitted(cli_bin, db_path, codehash, no_sigs):
        if codehash == keccak_hex(codes[EOA]):
            raise EmitError("EmitFailed")
        return "source"

    abi = [{"type": "function", "name": "unresolved_" + SEL[2:], "inputs": [], "outputs": []}]
    ast = tree(function("unresolved_" + SEL[2:], "0xabcdef01", 1))
    asked = []

    def compile_one(solc, source, outputs, version, strings=None):
        asked.append((outputs, version))
        return Compiled(None, abi=abi, runtime=b"\xaa", ast=ast)

    replayed = []

    def replay_together(rpc, calls, code, other):
        replayed.append((code, {(c.block, c.account, c.data.hex()[:8]) for c in calls}))
        return [(call, [outcome(ONE), outcome(ONE)]) for call in calls]

    monkeypatch.setattr(behavior_truth, "emit", emitted)
    monkeypatch.setattr(behavior_truth, "compile_skeleton", compile_one)
    monkeypatch.setattr(behavior_truth, "replay_together", replay_together)
    monkeypatch.setattr(behavior_truth, "replay_steered", lambda *_, **__: [])
    monkeypatch.setattr(behavior_truth, "replay_malformed", lambda *_: {})
    monkeypatch.setattr(behavior_truth, "replay_called_back", lambda *_: [])
    monkeypatch.setattr(behavior_truth, "replay_static", lambda *_: [])
    monkeypatch.setattr(behavior_truth, "replay_doubled", lambda *_: [])
    report = evaluate_behavior(db, tmp_path, None, block=20_000_000, no_sigs=True)
    assert (report["contracts"], report["failed"], report["same"]) == (3, 1, 2)
    assert asked[0] == (("abi",), evm_version(19_999_999))
    assert dict(replayed) == {codes[a]: {(20_000_000, a, SEL[2:])} for a in (A, B)}
    assert report["block"] == 20_000_000 and ("failures" in report) == (split == "dev")
    chosen = evaluate_behavior(db, tmp_path, None, block=20_000_000, contracts=1, no_sigs=True)
    assert chosen["contracts"] == 1


def test_a_catalog_can_have_verified_and_other_contracts(tmp_path, monkeypatch):
    db = tmp_path / "mixed.db"
    codes = {A: b"\x01" + SOLC, B: b"\x02"}
    catalog(db, [(address, code, 5) for address, code in codes.items()])
    named = [
        {"type": "function", "name": f"unresolved_{s[2:]}", "inputs": []} for s in (SEL, OTHER)
    ]
    conn = sqlite3.connect(db)
    conn.execute("UPDATE addresses SET source = 'created'")
    conn.execute(
        "CREATE TABLE verified_ground_truth"
        " (codehash, abi_json, compiler_version, compiler, sources_json)"
    )
    row = (keccak_hex(codes[A]), json.dumps(named[:1]), "0.4.26", "solc", "{}")
    conn.execute("INSERT INTO verified_ground_truth VALUES (?, ?, ?, ?, ?)", row)
    conn.commit()
    conn.close()
    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    ast = tree(*(function(f["name"], s, 1) for f, s in zip(named, (SEL, OTHER), strict=True)))
    skeleton = Compiled(None, abi=named, runtime=b"\xaa", ast=ast)
    monkeypatch.setattr(behavior_truth, "compile_skeleton", lambda *_: skeleton)
    monkeypatch.setattr(
        behavior_truth, "replay_together", lambda rpc, calls, *_: [(c, [ONE, ONE]) for c in calls]
    )
    asked = {}

    def made_up(rpc, known, block):
        asked.update({address: [f["name"] for f in abi] for address, abi, _ in known.values()})
        return {}

    monkeypatch.setattr(behavior_truth, "calls_from_abi", made_up)
    evaluate_behavior(db, tmp_path, None, block=20_000_000, no_sigs=True)
    # The ABI of the first one has one function, and the skeletons have two.
    assert asked == {A: [named[0]["name"]], B: [f["name"] for f in named]}
    asked.clear()
    evaluate_behavior(db, tmp_path, None, block=20_000_000, contracts=1, no_sigs=True)
    assert len(asked) == 1


def test_a_contract_that_calls_itself_keeps_its_code(tmp_path):
    call = Execution(5, A, A, 0, bytes.fromhex(SEL[2:]))
    _, (_, _, options) = behavior_truth._request(call, b"\x01")
    assert options["stateOverrides"][A] == {"balance": behavior_truth._BALANCE, "code": "0x01"}
    _, (_, _, options) = behavior_truth._request(call._replace(sender=EOA), b"\x01")
    assert options["stateOverrides"] == {
        A: {"code": "0x01"},
        EOA: {"balance": behavior_truth._BALANCE},
    }


def test_only_the_function_under_test_comes_from_the_skeleton():
    placed = place(Skeleton(b"\x02", SEL, OTHER, b"\x01"), A)
    assert placed == {
        A: {"code": "0x" + front(SEL, OTHER).hex()},
        behavior_truth._SKELETON: {"code": "0x02"},
        behavior_truth._ORIGINAL: {"code": "0x01"},
    }
    assert place(b"\x01", A) == {A: {"code": "0x01"}}


@pytest.mark.parametrize(("block", "runs"), [(4_370_000, False), (4_370_001, True)])
def test_a_skeleton_is_not_judged_where_the_code_in_front_of_it_cannot_run(block, runs):
    """`RETURNDATACOPY` is not there before Byzantium, so every skeleton would look wrong."""
    asked = []

    class Chain:
        def call_batch(self, requests):
            asked.append(len(requests))
            return [result(ONE, calls=[{"type": "CALL"}]) for _ in requests]

    call = Execution(block, A, EOA, 0, bytes.fromhex(SEL[2:]))
    skeleton = Skeleton(b"\x02", SEL, SEL, b"\x01")
    single = behavior_truth.replay(Chain(), call, b"\x01", skeleton)
    together = behavior_truth._run_together(Chain(), [call], [b"\x01", skeleton])
    assert (bool(single), bool(together)) == (runs, runs)
    assert asked == [2, 2] * runs
    if not runs:
        assert single.reason == together.reason == "before Byzantium"
    # The original code alone needs nothing in front of it.
    assert behavior_truth._run_together(Chain(), [call], [b"\x01"])


def test_a_missing_catalog_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        evaluate_behavior(tmp_path / "none.db", tmp_path / "evm-atlas", Node({}, {}))
