"""Offline tests for truth taken from block traces, against a fake archive node."""

from __future__ import annotations

import json
import sqlite3

import pytest
import zstandard
from test_split import GOLDEN, write_exe

from evm_atlas import activity_truth, cli
from evm_atlas.activity_truth import (
    Activity,
    embedded_compiler,
    evaluate_activity,
    judge_claims,
    observe_transaction,
    sample_active,
    score_activity,
    split_of,
)
from evm_atlas.slot_trace import TRACER
from evm_atlas.split import keccak_hex, mark_split

A, B, C = ("0x" + digit * 40 for digit in "abc")
SEL, OTHER = "0x11223344", "0x55667788"
TOPIC = keccak_hex(b"Moved(address,uint256)")
ARGS = "00" * 32


def frame(to=A, data=SEL + ARGS, kind="CALL", value=0, topics=(), calls=(), **extra):
    logs = [{"address": to, "topics": [topic]} for topic in topics]
    return {
        "type": kind,
        "from": C,
        "to": to,
        "input": data,
        "value": hex(value),
        "logs": logs,
        "calls": list(calls),
        **extra,
    }


def slots(read=(), written=(), hashed=(), tload=False, tstore=False):
    return {
        "read": list(read),
        "written": list(written),
        "hashed": list(hashed),
        "tload": tload,
        "tstore": tstore,
    }


def reverted(output, **kwargs):
    return frame(error="execution reverted", output=output, **kwargs)


# --- reading traces ---------------------------------------------------------


def test_logs_belong_to_the_code_that_ran_them():
    seen = observe_transaction(
        frame(calls=[frame(to=B, data=OTHER, kind="DELEGATECALL", topics=[TOPIC])])
    )
    assert (seen[A].events, seen[B].events) == (set(), {TOPIC})
    assert (seen[A].selectors, seen[B].selectors) == ({SEL}, {OTHER})


@pytest.mark.parametrize(
    "topic",
    [
        SEL + "00" * 28,  # ds-note logs msg.sig as topic 0
        "0x" + "00" * 31 + "01",
        "0x" + "00" * 12 + "ab" * 20,  # an address
    ],
)
def test_topics_that_are_not_hashes_are_ignored(topic):
    assert observe_transaction(frame(topics=[topic]))[A].events == set()


@pytest.mark.parametrize(
    ("call", "writes"),
    [
        (frame(topics=[TOPIC]), True),
        (frame(calls=[frame(to=B, topics=[TOPIC])]), True),
        (frame(calls=[frame(to=B, value=1)]), True),
        (frame(calls=[frame(to=B, kind="CREATE2")]), True),
        (frame(calls=[frame(to=B, kind="SELFDESTRUCT")]), True),
        (frame(slots=slots(written=["0"])), True),
        (frame(slots=slots(tstore=True)), True),
        (
            frame(calls=[frame(B, OTHER, "DELEGATECALL", slots=slots(written=["0"]))]),
            True,
        ),
        (frame(calls=[reverted("0x", to=B, slots=slots(written=["0"]))]), False),
        (frame(slots=slots(read=["0"], tload=True)), False),
        (frame(), False),
        (frame(calls=[frame(to=B)]), False),
        (frame(calls=[frame(to=B, kind="STATICCALL")]), False),
        # The callee reverted, so whatever it did is undone, and STATICCALL would revert too.
        (frame(calls=[reverted("0x", to=B, value=1)]), False),
        # The delegate inherits the value; none is sent.
        (frame(calls=[frame(to=B, kind="DELEGATECALL", value=1)]), False),
    ],
)
def test_writers(call, writes):
    assert observe_transaction(call)[A].writers == ({SEL} if writes else set())


@pytest.mark.parametrize(
    ("used", "reads"),
    [
        (slots(read=["0"]), True),
        (slots(written=["0"]), True),
        (slots(tload=True), True),
        (slots(tstore=True), True),
        (slots(hashed=["0x" + ARGS]), False),
    ],
)
def test_readers(used, reads):
    assert observe_transaction(frame(slots=used))[A].readers == ({SEL} if reads else set())
    assert observe_transaction(reverted("0x", slots=used))[A].readers == set()


def test_variables_belong_to_the_code_that_accessed_them():
    codes = {A: bytes.fromhex("6005"), B: bytes.fromhex("6007")}
    accessed = slots(read=["5", "7"])
    delegate = frame(to=B, data=OTHER, kind="DELEGATECALL", slots=accessed)
    seen = observe_transaction(reverted("0x", calls=[delegate], slots=accessed), codes)
    assert (seen[A].values, seen[B].values) == ({"0x5"}, {"0x7"})  # even if the call failed
    unknown = observe_transaction(frame(slots=accessed))[A]
    assert unknown.values == set() and unknown.readers == {SEL}


def test_stored_variables_are_recorded_apart():
    codes = {A: bytes.fromhex("60056007")}
    seen = observe_transaction(frame(slots=slots(read=["5", "7"], written=["7"])), codes)[A]
    assert (seen.values, seen.stored_values, seen.stored_mappings) == (
        {"0x5", "0x7"},
        {"0x7"},
        set(),
    )


def test_only_a_call_with_value_proves_payable():
    assert observe_transaction(frame(value=1))[A].paid == {SEL}
    # Library functions accept inherited value although they cannot be declared payable.
    assert observe_transaction(frame(value=1, kind="DELEGATECALL"))[A].paid == set()
    assert observe_transaction(reverted("0x", value=1))[A].paid == set()


def test_errors_belong_to_the_code_that_raised_them():
    error = SEL + ARGS
    seen = observe_transaction(reverted(error, calls=[reverted(error, to=B, data=OTHER)]))
    assert (seen[A].errors, seen[B].errors) == (set(), {SEL})
    assert seen[A].selectors == set()  # a failed call does not show that the function exists


@pytest.mark.parametrize("output", ["0x", "0x08c379a0" + ARGS * 3, "0x4e487b71" + ARGS, SEL + "00"])
def test_other_revert_data_is_not_a_custom_error(output):
    assert observe_transaction(reverted(output))[A].errors == set()
    out_of_gas = frame(error="out of gas", output=SEL)
    assert observe_transaction(out_of_gas)[A].errors == set()


def test_forwarded_calldata_may_have_arguments_appended():
    data = SEL + ARGS
    for passed in (data, data + "ff" * 20):
        seen = observe_transaction(
            frame(data=data, calls=[frame(to=B, data=passed, kind="DELEGATECALL")])
        )
        assert (seen[A].forwarded, seen[A].selectors, seen[B].selectors) == ({SEL}, set(), {SEL})
    seen = observe_transaction(frame(calls=[frame(to=B, data=data, kind="CALL")]))
    assert (seen[A].forwarded, seen[A].selectors) == (set(), {SEL})


def test_accepted_calldata_that_names_no_function():
    assert observe_transaction(frame(data="0x"))[A] == Activity(short={"0x"})
    assert observe_transaction(frame(data="0x1122"))[A] == Activity(short={"0x1122"})
    assert not observe_transaction(reverted("0x", data="0x"))[A]


def test_every_log_is_recorded_with_its_number_of_topics():
    computed = SEL + "00" * 28
    root = frame(topics=[TOPIC, computed])
    root["logs"] += [{"address": A, "topics": []}, {"address": A, "topics": [TOPIC, computed]}]
    assert observe_transaction(root)[A].logs == {f"{TOPIC}:1", f"{computed}:1", ":0", f"{TOPIC}:2"}
    assert observe_transaction({**root, "error": "execution reverted"})[A].logs == set()


def test_calls_belong_to_the_code_that_made_them():
    inner = frame(to=B, kind="DELEGATECALL", calls=[frame(to=C, kind="STATICCALL")])
    seen = observe_transaction(frame(calls=[inner, {"type": "SELFDESTRUCT", "from": A, "to": C}]))
    assert (seen[A].made, seen[B].made, seen[C].made) == (
        {"DELEGATECALL", "SELFDESTRUCT"},
        {"STATICCALL"},
        set(),
    )


def test_stored_slots_are_recorded_even_if_no_variable_explains_them():
    codes = {A: bytes.fromhex("6005")}
    computed = f"{1 << 200:x}"
    root = frame(slots=slots(read=["9"], written=["5", "77", computed]))
    seen = observe_transaction(root, codes)[A]
    assert seen.stored_values == {"0x5"}
    assert seen.stored_at == {"values:0x5", "values:0x77", "values:0x" + computed}
    # A call that failed later stored as well.
    assert (
        observe_transaction({**root, "error": "out of gas"}, codes)[A].stored_at == seen.stored_at
    )


def test_creations_are_not_calls_to_a_function():
    assert observe_transaction(frame(kind="CREATE")) == {}
    assert observe_transaction({"type": "CREATE", "from": C}) == {}  # failed creation


# --- scoring ----------------------------------------------------------------

CODE = bytes.fromhex("63" + SEL[2:] + "14" + "7f" + TOPIC[2:] + "a1")


def analysis(selector=SEL, mutability="payable", topic=TOPIC, proxy="none"):
    return {
        "dispatch": {
            "functions": [{"selector": selector, "mutability": mutability}],
            "events": [{"topic0": topic, "log_arity": 1}],
        },
        "proxy": {"kind": proxy},
    }


def test_perfect_analysis_has_no_errors():
    activity = Activity(selectors={SEL}, writers={SEL}, paid={SEL}, events={TOPIC})
    assert score_activity(activity, analysis(), CODE)["errors"] == {}


@pytest.mark.parametrize("mutability", ["view", "pure"])
def test_contradicted_mutability(mutability):
    activity = Activity(selectors={SEL}, writers={SEL}, paid={SEL})
    errors = score_activity(activity, analysis(mutability=mutability), CODE)["errors"]
    assert errors == {"writers_wrong": [SEL], "paid_wrong": [SEL]}


def test_reading_storage_contradicts_pure_only():
    activity = Activity(selectors={SEL}, readers={SEL})
    assert score_activity(activity, analysis(mutability="view"), CODE)["errors"] == {}
    errors = score_activity(activity, analysis(mutability="pure"), CODE)["errors"]
    assert errors == {"readers_wrong": [SEL]}


def test_a_slot_of_the_wrong_kind_is_missed():
    recovered = [{"slot": "0x05", "is_mapping": True}, {"slot": "0x7", "is_mapping": False}]
    activity = Activity(mappings={"0x5"}, values={"0x5", "0x7"})
    score = score_activity(activity, {"symbolic": {"storage_slots": recovered}}, CODE)
    assert score["errors"] == {"values": ["0x5"]}
    assert (score["counts"]["values_found"], score["counts"]["values_attainable"]) == (1, 2)


def test_slots_of_the_callers_of_a_library_are_not_missed():
    large = hex(1 << 200)
    activity = Activity(mappings={"0x5"}, values={"0x7", large})
    library = b"\x73" + bytes(20) + b"\x30\x14" + CODE
    score = score_activity(activity, {}, library)
    assert score["errors"] == {"values": [large]}
    counts = score["counts"]
    assert (counts["values_observed"], counts["values_attainable"]) == (2, 1)
    assert score_activity(activity, {}, CODE)["counts"]["values_attainable"] == 2


def test_a_variable_seen_stored_to_is_not_read_only():
    entries = [(5, False, "read"), (6, False, "read_write"), (5, True, "write")]
    recovered = [{"slot": hex(s), "is_mapping": m, "access": a} for s, m, a in entries]
    activity = Activity(
        values={"0x5", "0x6", "0x7"},
        mappings={"0x5"},
        stored_values={"0x5", "0x6", "0x7"},
        stored_mappings={"0x5"},
    )
    score = score_activity(activity, {"symbolic": {"storage_slots": recovered}}, CODE)
    # 0x7 is missed altogether, which `values` already counts.
    assert score["errors"] == {"values": ["0x7"], "stored_values_wrong": ["0x5"]}
    assert (score["counts"]["stored"], score["counts"]["stored_wrong"]) == (3, 1)


def test_a_stored_slot_whose_hash_the_compiler_evaluated_belongs_to_its_variable():
    """`list[i][j] = v` for a list of lists at slot 5: the first hash is a constant, the second is computed."""

    def word(value):
        return value.to_bytes(32, "big")

    first = int(keccak_hex(word(5)), 16)
    code = b"\x60\x05\x7f" + word(first)
    element = int(keccak_hex(word(first + 2)), 16) + 1
    used = slots(written=[f"{element:x}"], hashed=[f"0x{word(first + 2).hex()}"])
    activity = observe_transaction(frame(slots=used), {A: code})[A]
    assert activity.stored_at == {f"values:{first + 2:#x}"}
    activity.fold_slots(code)
    assert activity.stored_at == {f"values:0x5|values:{first + 2:#x}"}


def claims(activity, **symbolic):
    events = [{"topic0": TOPIC, "log_arity": 2}]
    verdicts = judge_claims(activity, {"dispatch": {"events": events}, "symbolic": symbolic})
    return {kind: {k: v for k, v in found.items() if v} for kind, found in verdicts.items()}


def test_a_log_is_listed_admitted_or_denied():
    listed, other = f"{TOPIC}:2", {f"{TOPIC}:3", ":0", OTHER + "00" * 28 + ":1"}
    activity = Activity(logs={listed} | other)
    assert claims(activity)["logs"] == {"listed": {listed}, "denied": other}
    assert claims(activity, unlisted_logs=1)["logs"] == {"listed": {listed}, "admitted": other}


def test_a_stored_slot_is_listed_admitted_or_denied():
    large = 1 << 200
    entries = [
        ("0x5", True, "write"),
        ("0x3", False, "write"),
        ("0x4", False, "read"),
        (hex(large), False, "read_write"),
    ]
    recovered = [{"slot": s, "is_mapping": m, "access": a} for s, m, a in entries]
    listed = {"mappings:0x5", "mappings:0x5|mappings:0x7", "values:0x3", f"values:{large:#x}"}
    # For all that the analysis says, these are elements of arrays that begin at the slots 3 and 5.
    unclear = {"values:0x4", "values:0x9", "mappings:0x7"}
    denied = {
        "mappings:0x3",  # an element of a mapping whose key is the slot of a listed variable
        "values:0x2",
        f"values:{large + 5:#x}",  # members of a struct are listed one by one
    }
    activity = Activity(stored_at=listed | unclear | denied)
    found = claims(activity, storage_slots=recovered)["stores"]
    assert found == {"listed": listed, "unclear": unclear, "denied": denied}
    found = claims(activity, storage_slots=recovered, unresolved_storage_writes=2)["stores"]
    assert found == {"listed": listed, "admitted": unclear | denied}


@pytest.mark.parametrize(
    ("name", "kind", "admits"),
    [
        ("symbolic", "exploration_cap", True),
        ("dispatch", "exploration_cap", False),  # the search for functions is another one
        ("symbolic", "undefined_opcode", False),
    ],
)
def test_a_note_about_a_limit_admits_that_logs_and_stores_are_missing(name, kind, admits):
    """Such an analysis has not seen what it did not follow, so it cannot count it either."""
    log, store = f"{TOPIC}:3", "values:0x2"
    activity = Activity(logs={log}, stored_at={store}, made={"CALL"})
    notes = [{"pass": name, "kind": kind, "message": "a limit"}]
    verdicts = judge_claims(activity, {"diagnostics": notes})
    verdict = "admitted" if admits else "denied"
    assert (verdicts["logs"], verdicts["stores"]) == ({verdict: {log}}, {verdict: {store}})
    # No limit cuts short how calls are counted.
    assert verdicts["calls"] == {"denied": {"CALL"}}


@pytest.mark.parametrize("op", sorted(activity_truth._COUNTED_AS))
def test_a_call_that_no_opcode_can_make_is_denied(op):
    counts = {activity_truth._COUNTED_AS[op]: 1}
    assert claims(Activity(made={op}), **counts)["calls"] == {"listed": {op}}
    others = {name: 1 for name in activity_truth._COUNTED_AS.values() if name not in counts}
    assert claims(Activity(made={op}), **others)["calls"] == {"denied": {op}}


def test_activity_recorded_before_stores_is_still_readable():
    old = {
        k: v for k, v in json.loads(Activity(values={"0x5"}).to_json()).items() if "stored" not in k
    }
    assert Activity.from_json(json.dumps(old)) == Activity(values={"0x5"})


def test_missed_functions_and_events():
    activity = Activity(selectors={SEL}, writers={SEL}, events={TOPIC}, errors={SEL})
    score = score_activity(activity, {}, CODE)
    assert score["errors"] == {"selectors": [SEL], "events": [TOPIC], "errors": [SEL]}
    assert score["counts"]["writers"] == 0  # no label to contradict


@pytest.mark.parametrize("selector", [OTHER, "0x00000001", "0x00001122", "0x11220000"])
def test_first_calldata_bytes_that_the_code_cannot_test_are_not_functions(selector):
    code = CODE + bytes(8) + b"\x11\x22\0\0" + b"\0\0\x11\x22"
    score = score_activity(Activity(selectors={selector}), {}, code)
    counts = score["counts"]
    assert (counts["selectors_observed"], counts["selectors_attainable"]) == (1, 0)


@pytest.mark.parametrize(
    ("selector", "code", "found"),
    [
        ("0x00abcdef", "62abcdef", True),  # the leading zero byte is not pushed
        ("0x11223344", "6304488cd160e21b", True),  # `msg.sig ==`: shifted right by two
        ("0x11223344", "6304488cd260e21b", False),
        ("0x11223344", "04488cd1", False),  # not an immediate
        ("0x40010000", "61400160101b", False),  # two bytes occur anywhere
    ],
)
def test_selector_encodings(selector, code, found):
    counts = score_activity(Activity(selectors={selector}), {}, bytes.fromhex(code))["counts"]
    assert counts["selectors_attainable"] == found


def test_forwarding_is_a_proxy_only_for_selectors_missing_from_the_code():
    declared = score_activity(Activity(forwarded={SEL}), {}, CODE)
    assert declared["counts"]["proxies"] == 0 and declared["errors"] == {}
    unknown = Activity(forwarded={SEL, OTHER})
    errors = score_activity(unknown, {}, CODE)["errors"]
    assert errors == {"proxy": [SEL, OTHER], "fallback": [OTHER]}
    found = score_activity(unknown, analysis(proxy="custom_delegatecall"), CODE)
    assert found["counts"]["proxies_found"] == 1


@pytest.mark.parametrize(
    ("activity", "accepts"),
    [
        (Activity(short={"0x"}), True),
        (Activity(selectors={OTHER}), True),
        (Activity(forwarded={OTHER}), True),
        (Activity(selectors={SEL}), False),  # a function, although this analysis misses it
        (Activity(selectors={"0x00000001"}), False),  # those bytes could be in any code
        (Activity(events={TOPIC}), False),
    ],
)
def test_accepting_an_unmatched_call_needs_a_fallback(activity, accepts):
    missed = score_activity(activity, {}, CODE)
    assert ("fallback" in missed["errors"]) == accepts
    assert (missed["counts"]["fallbacks"], missed["counts"]["fallbacks_found"]) == (accepts, 0)
    found = score_activity(activity, {"dispatch": {"has_fallback_or_receive": True}}, CODE)
    assert "fallback" not in found["errors"] and found["counts"]["fallbacks_found"] == accepts


def test_a_selector_that_the_analysis_found_is_no_unmatched_call():
    """Not every encoding of a selector can be recognized in the code."""
    score = score_activity(Activity(selectors={OTHER}), analysis(selector=OTHER), CODE)
    assert score["counts"]["fallbacks"] == 0


@pytest.mark.parametrize(
    ("trailer", "expected"),
    [
        (b"\x64solc\x43\x00\x08\x1c\x00\x33", "solidity 0.8"),
        (b"\x65vyper\x83\x00\x03\x0a\x00\x33", "vyper 0.3"),
        (b"\xa1\x65bzzr0\x58\x20" + b"\x11" * 32 + b"\x00\x29", "solidity <0.5.9"),
        (b"\x64solc\x43\x00", "no version"),  # truncated
        (b"\x64solc\x43\x36\x15\x00", "no version"),  # data that a verifier compares with
        (b"", "no version"),
    ],
)
def test_embedded_compiler(trailer, expected):
    assert embedded_compiler(CODE + trailer) == expected


# --- sampling and catalogs --------------------------------------------------

INGEST = """
import json, sqlite3, sys, zstandard
from Crypto.Hash import keccak
assert sys.argv[sys.argv.index("--source") + 1] == "trace"
conn = sqlite3.connect(sys.argv[sys.argv.index("--db") + 1])
conn.executescript('''
CREATE TABLE IF NOT EXISTS bytecodes (codehash PRIMARY KEY, analysis_json, bytecode_zstd);
CREATE TABLE IF NOT EXISTS addresses (address PRIMARY KEY, codehash, block_number);
CREATE TABLE IF NOT EXISTS verified_ground_truth (codehash, contract_name, abi_json);
''')
for line in open(sys.argv[2], encoding="utf-8"):
    row = json.loads(line)
    code = bytes.fromhex(row["bytecode"][2:])
    codehash = "0x" + keccak.new(digest_bits=256, data=code).hexdigest()
    blob = zstandard.ZstdCompressor().compress(code)
    conn.execute("INSERT INTO bytecodes VALUES (?, '{}', ?)", (codehash, blob))
    conn.execute("INSERT INTO addresses VALUES (?, ?, ?)",
                 (row["address"], codehash, row["block_number"]))
conn.commit()
"""


class FakeNode:
    """Every block runs all `codes`; each logs once and stores to a constant slot per call."""

    def __init__(self, codes: dict[str, bytes]) -> None:
        self.codes = codes

    def block_number(self) -> int:
        return 1000

    def call(self, method, params):
        assert method == "debug_traceBlockByNumber"
        block, tracer = int(params[0], 16), params[1]["tracer"]
        if tracer == "prestateTracer":
            accounts = {a: {"code": "0x" + code.hex()} for a, code in self.codes.items()}
            return [{"result": accounts | {C: {"balance": "0x1"}}}]
        accounts = [*self.codes, C]
        failed = [{"error": "tracer timeout"}]  # one transaction that no tracer can replay
        if tracer == TRACER:
            return [{"result": [slots(written=[SEL[2:]])]} for _ in accounts] + failed
        assert params[1]["tracerConfig"] == {"withLog": True}
        data = "0x63" + f"{block:06x}"
        return [{"result": frame(to=a, data=data, topics=[TOPIC])} for a in accounts] + failed


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("EVM_ATLAS_BIN", str(write_exe(tmp_path / "ingest", INGEST)))
    # Distinct opcode sequences; the metadata-free codes cover both splits.
    codes = {f"0x{n:040x}": CODE + b"\x01" * n for n in range(1, 25)}
    return FakeNode(codes), tmp_path


def sample(node, db, split, exclude=(), **kwargs):
    return sample_active(db, split, list(exclude), GOLDEN, rpc=node, blocks=3, **kwargs)


def codehashes(db):
    return {h for (h,) in sqlite3.connect(db).execute("SELECT codehash FROM observed_activity")}


def test_splits_partition_the_active_code(world):
    node, tmp_path = world
    dev, holdout = tmp_path / "dev.db", tmp_path / "holdout.db"
    lines: list[str] = []
    result = sample(node, dev, "dev", progress=lines.append)
    sample(node, holdout, "holdout")
    assert codehashes(dev) and codehashes(holdout)
    assert codehashes(dev).isdisjoint(codehashes(holdout))
    assert codehashes(dev) | codehashes(holdout) == {keccak_hex(c) for c in node.codes.values()}
    assert result["stats"]["ingested"] + result["stats"]["other_split"] == len(node.codes)
    assert "0x" not in json.dumps(result) + "".join(lines)

    # Activity is merged over blocks, and a second run adds nothing it already has.
    [raw] = sqlite3.connect(dev).execute("SELECT activity_json FROM observed_activity LIMIT 1")
    activity = Activity.from_json(raw[0])
    assert len(activity.selectors) == 3 and activity.writers == activity.selectors
    assert activity.values == activity.stored_values == {SEL}
    assert sample(node, dev, "dev")["stats"]["ingested"] == 0


def test_excluded_clones_and_delegated_accounts_are_not_sampled(world):
    node, tmp_path = world
    verified = tmp_path / "verified.db"
    conn = sqlite3.connect(verified)
    conn.executescript(
        "CREATE TABLE bytecodes (codehash, bytecode_zstd);"
        "CREATE TABLE verified_ground_truth (contract_name, abi_json);"
    )
    clones = [c.replace(bytes.fromhex(SEL[2:]), b"\x99" * 4) for c in node.codes.values()]
    conn.executemany(
        "INSERT INTO bytecodes VALUES (?, ?)",
        [(keccak_hex(c), zstandard.ZstdCompressor().compress(c)) for c in clones],
    )
    conn.commit()
    conn.close()
    assert "duplicate" in sample(node, tmp_path / "dev.db", "dev", [verified])["stats"]
    assert not (codehashes_or_empty(tmp_path / "dev.db"))

    eoas = FakeNode({A: bytes.fromhex("ef0100" + "bb" * 20)})
    assert sample(eoas, tmp_path / "eoa.db", "dev")["stats"] == {
        "blocks": 3,
        "codes": 0,
        "ingested": 0,
    }


def codehashes_or_empty(db):
    try:
        return codehashes(db)
    except sqlite3.OperationalError:
        return set()


def add(db, code, activity, predicted):
    conn = sqlite3.connect(db)
    conn.executescript(
        "CREATE TABLE IF NOT EXISTS bytecodes (codehash, analysis_json, bytecode_zstd);"
        "CREATE TABLE IF NOT EXISTS observed_activity (codehash, activity_json);"
    )
    blob = zstandard.ZstdCompressor().compress(code)
    codehash = keccak_hex(code)
    conn.execute("INSERT INTO bytecodes VALUES (?, ?, ?)", (codehash, json.dumps(predicted), blob))
    conn.execute("INSERT INTO observed_activity VALUES (?, ?)", (codehash, activity.to_json()))
    conn.commit()
    conn.close()


def test_blind_reports_contain_aggregates_only(tmp_path, capsys):
    dev, holdout = tmp_path / "dev.db", tmp_path / "holdout.db"
    mark_split(holdout, "holdout")
    activity = Activity(selectors={SEL}, writers={SEL}, events={TOPIC}, logs={f"{TOPIC}:1"})
    solc = b"\x64solc\x43\x00\x08\x1c\x00\x33"
    for db in (dev, holdout):
        for n in range(6):
            add(db, CODE + bytes([n]) + solc, activity, analysis() if n else {})
        add(db, CODE, activity, {})

    report = evaluate_activity(dev)
    assert report["selectors"]["attainable_recall"] == round(5 / 7, 4)
    assert report["writers"] == {"called_view_or_pure": 0, "total": 5, "accuracy": 1.0}
    assert {s: r["contracts"] for s, r in report["by_stratum"].items()} == {
        "no version": 1,
        "solidity 0.8": 6,
    }
    assert [f["selectors"] for f in report["failures"]] == [[SEL], [SEL]]
    assert [f["logs_denied"] for f in report["failures"]] == [[f"{TOPIC}:1"]] * 2
    assert report["logs"] == {"listed": 5, "admitted": 0, "unclear": 0, "denied": 2}

    assert cli.main(["activity-eval", "--db", str(holdout)]) == 0
    out = capsys.readouterr().out
    blind = json.loads(out)
    assert blind["blind"] is True
    assert (blind["selectors"], blind["logs"]) == (report["selectors"], report["logs"])
    assert set(blind["by_stratum"]) == {"other"}
    assert "0x" not in out and "failures" not in blind


def test_missing_catalog_is_not_created(tmp_path):
    with pytest.raises(FileNotFoundError):
        evaluate_activity(tmp_path / "typo.db")
    assert not (tmp_path / "typo.db").exists()


def test_split_is_shared_by_clones():
    clone = CODE.replace(bytes.fromhex(SEL[2:]), b"\x99" * 4)
    assert split_of(CODE) == split_of(clone)
    assert {split_of(CODE + b"\x01" * n) for n in range(16)} == set(activity_truth.SPLITS)
