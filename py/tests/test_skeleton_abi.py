"""Offline tests for scoring what an emitted skeleton declares."""

from __future__ import annotations

from collections import Counter

import pytest

from evm_atlas import skeleton_abi
from evm_atlas.eval_loop import keccak256_hex


def params(*types, indexed=()):
    return [{"name": "", "type": t, "indexed": n in indexed} for n, t in enumerate(types)]


def function(name, inputs=(), outputs=(), mutability="view"):
    return {
        "type": "function",
        "name": name,
        "inputs": params(*inputs),
        "outputs": params(*outputs),
        "stateMutability": mutability,
    }


def event(name, *types, indexed=(), anonymous=False):
    inputs = params(*types, indexed=indexed)
    return {"type": "event", "name": name, "inputs": inputs, "anonymous": anonymous}


def unresolved(truth, suffix="", **kwargs):
    sig = f"{truth['name']}({','.join(p['type'] for p in truth['inputs'])})"
    return function(f"unresolved_{keccak256_hex(sig)[2:10]}{suffix}", **kwargs)


def score(truth, skeleton):
    return skeleton_abi.summarize_interface(skeleton_abi.score_interface(truth, skeleton))


def pick(entry, *keys):
    return tuple(entry[key] for key in keys)


TRANSFER = function("transfer", ["address", "uint256"], ["bool"], "nonpayable")


def test_exact_skeleton_scores_one_everywhere():
    abi = [TRANSFER, event("E", "address", indexed=[0]), {**event("X", "uint256"), "type": "error"}]
    report = score(abi, abi)
    for name in ("functions", "events", "errors", "returns"):
        assert pick(report[name], "tp", "pred", "gt", "f1") == (1, 1, 1, 1.0), name
    assert report["mutability"] == {"exact": 1, "checked": 1}
    assert report["events"]["indexed_exact"] == 1


def test_fallbacks_match_by_kind_and_mutability():
    receive = {"type": "receive", "stateMutability": "payable"}
    fallback = {"type": "fallback", "stateMutability": "payable"}
    legacy = {"type": "fallback", "payable": True}
    refusing = {"type": "fallback", "stateMutability": "nonpayable"}
    for truth, skeleton, expected in [
        ([receive, refusing], [receive, refusing], (2, 2, 2)),
        ([legacy], [fallback], (1, 1, 1)),
        ([receive], [fallback], (0, 1, 1)),
        ([refusing], [fallback], (0, 1, 1)),
        ([], [fallback], (0, 1, 0)),
        ([receive], None, (0, 0, 1)),
    ]:
        assert pick(score(truth, skeleton)["fallbacks"], "tp", "pred", "gt") == expected
    unjudged = skeleton_abi.score_interface([], [fallback, function("f")], fallbacks=False)
    assert (unjudged["pred_fallbacks"], unjudged["pred_functions"]) == (0, 1)


def test_placeholder_is_a_wrong_signature_with_the_right_selector():
    report = score([TRANSFER], [unresolved(TRANSFER, mutability="nonpayable")])
    assert pick(report["functions"], "tp", "pred", "gt") == (0, 1, 1)
    assert pick(report["functions"], "unnamed", "wrong_name") == (1, 0)
    assert pick(report["unnamed_parameters"], "tp", "pred", "gt") == (0, 0, 1)
    assert pick(report["returns"], "tp", "pred", "gt") == (0, 0, 1)
    assert report["mutability"] == {"exact": 1, "checked": 1}


@pytest.mark.parametrize(
    ("inputs", "outputs", "found"),
    [
        (["address", "uint256"], ["bool"], 1),
        (["address"], ["uint256"], 0),
        (["uint256", "address"], ["bool", "bool"], 0),
    ],
)
def test_types_inferred_for_a_placeholder_are_scored_exactly(inputs, outputs, found):
    report = score([TRANSFER], [unresolved(TRANSFER, "_2", inputs=inputs, outputs=outputs)])
    assert pick(report["unnamed_parameters"], "tp", "pred", "gt") == (found, 1, 1)
    assert pick(report["returns"], "tp", "pred", "gt") == (found, 1, 1)


def test_missing_types_are_only_credited_where_there_are_types():
    """`f()` without results must not count as a recovered parameter or return list."""
    getter = function("f")
    report = score([getter], [unresolved(getter)])
    assert pick(report["unnamed_parameters"], "tp", "pred", "gt") == (0, 0, 0)
    assert pick(report["returns"], "tp", "pred", "gt") == (0, 0, 0)

    invented = score([getter], [unresolved(getter, inputs=["uint256"], outputs=["uint256"])])
    assert pick(invented["unnamed_parameters"], "tp", "pred", "gt") == (0, 1, 0)
    assert pick(invented["returns"], "tp", "pred", "gt") == (0, 1, 0)


def struct(*types, suffix=""):
    return {"type": f"tuple{suffix}", "components": params(*types)}


@pytest.mark.parametrize(
    ("one", "other"),
    [
        (params("uint256"), params("bytes32")),
        (params("int256[]"), params("uint[]")),
        (params("address"), params("uint160")),
        (params("string"), params("bytes")),
        (params("uint8[3]"), params("uint8", "uint8", "uint8")),
        (params("bool[2][2]"), params("bool[4]")),
        ([struct("uint256", "address")], params("bytes32", "address")),
        ([struct("bool", "address", suffix="[2]")], params("bool", "address", "bool", "address")),
        ([struct("bool", "bool", suffix="[]")], params("bool[2][]")),
        # A dynamic array of fixed length is encoded like a dynamic struct.
        (params("string[2]"), [struct("string", "bytes")]),
    ],
)
def test_types_with_the_same_encoding(one, other):
    assert skeleton_abi.encoding(one) == skeleton_abi.encoding(other)


@pytest.mark.parametrize(
    ("one", "other"),
    [
        (params("uint256"), params("uint128")),
        (params("uint32"), params("bytes4")),
        (params("uint24"), params("int24")),
        (params("address"), params("bytes20")),
        (params("bool"), params("uint8")),
        (params("uint256"), params("uint256", "uint256")),
        (params("uint256"), []),
        (params("bytes"), params("uint8[]")),
        (params("uint256[2]"), params("uint256[]")),
        # The members of a dynamic struct are behind an offset.
        ([struct("uint256", "string")], params("uint256", "string")),
        (params("uint256[][2]"), params("uint256[]", "uint256[]")),
        (params("bool[2][]"), params("bool[][2]")),
        ([struct("uint256", suffix="[]"), *params("bool")], [struct("uint256", "bool")]),
    ],
)
def test_types_with_different_encodings(one, other):
    assert skeleton_abi.encoding(one) != skeleton_abi.encoding(other)


@pytest.mark.parametrize(
    ("declared", "internal", "encoded"),
    [
        ("IOracle", "contract IOracle", "address"),
        ("IOracle[2][]", "contract IOracle[2][]", "address[2][]"),
        ("Lib.Mode", "enum Lib.Mode", "uint8"),
        ("Lib.Set storage", "struct Lib.Set", "uint256"),
        ("mapping(address => bool) storage", None, "uint256"),
        # Outside of libraries the ABI has elementary types already, and enums can be larger.
        ("address", "contract IOracle", "address"),
        ("uint16", "enum Mode", "uint16"),
    ],
)
def test_library_types_are_encoded_like_elementary_ones(declared, internal, encoded):
    param = {"type": declared, "internalType": internal}
    assert skeleton_abi.encoding([param]) == skeleton_abi.encoding(params(encoded))


@pytest.mark.parametrize("internal", [None, 1, "enum IOracle2", "contract Other", "struct IOracle"])
def test_named_types_are_not_guessed(internal):
    assert skeleton_abi.encoding([{"type": "IOracle", "internalType": internal}]) == "IOracle"


def test_encoding_of_unusual_types_stays_small():
    huge = [struct("address", "bool", suffix="[1000000000]")]
    assert skeleton_abi.encoding(huge) == "<address,bool>*1000000000"
    assert skeleton_abi.encoding(params("uint256[1000000000]")) == "uint256*1000000000"
    for malformed in (None, "uint256", [None, "x"], [{"type": 1}], [{"type": "a\nb[2"}]):
        assert isinstance(skeleton_abi.encoding(malformed), str)
    assert skeleton_abi.encoding([{"type": "tuple"}]) == ""


def test_same_encoding_is_scored_next_to_the_exact_types():
    truth = [function("f", ["bytes32"], ["int256"]), function("g", ["bool"], ["bool"])]
    skeleton = [
        unresolved(truth[0], inputs=["uint256"], outputs=["uint256"]),
        unresolved(truth[1], inputs=["uint256"], outputs=["bool"]),
    ]
    report = score(truth, skeleton)
    assert pick(report["returns"], "tp", "pred", "gt") == (1, 2, 2)
    assert pick(report["returns"]["same_encoding"], "tp", "precision", "recall") == (2, 1.0, 1.0)
    assert pick(report["unnamed_parameters"], "tp", "pred", "gt") == (0, 2, 2)
    assert report["unnamed_parameters"]["same_encoding"]["tp"] == 1
    assert "same_encoding" not in report["functions"]


def test_type_differences_list_only_what_is_wrong():
    truth = [function("f", ["bytes32"], ["int256"]), function("g", ["bool"], ["bool"])]
    truth.append(function("silent", ["bool"]))
    skeleton = [
        unresolved(truth[0], inputs=["uint256"], outputs=["uint256"]),  # same encoding
        unresolved(truth[1], outputs=["uint8"]),  # claims nothing about the parameters
        function("silent", ["bool"], ["string"]),
        function("unknown", [], ["bool"]),  # not in the ABI, so nothing to compare with
    ]
    assert skeleton_abi.type_differences(truth, skeleton) == {
        "returns: bool -> uint8": 1,
        "returns: nothing -> bytes": 1,
    }


def test_selector_collision_is_a_wrong_name():
    """Both signatures hash to 0x42966c68, so a selector comparison would accept either."""
    burn = function("burn", ["uint256"], mutability="nonpayable")
    clash = function("collate_propagate_storage", ["bytes16"], mutability="nonpayable")
    report = score([burn], [clash])
    assert pick(report["functions"], "tp", "pred", "wrong_name", "unnamed") == (0, 1, 1, 0)
    # The parameters came with the wrong name, not from inference.
    assert report["unnamed_parameters"]["pred"] == 0


def test_function_outside_the_abi_costs_precision_only():
    extra = function("other", outputs=["uint256"])
    report = score([TRANSFER], [TRANSFER, extra])
    assert pick(report["functions"], "precision", "recall", "wrong_name") == (0.5, 1.0, 0)
    assert pick(report["returns"], "precision", "recall") == (0.5, 1.0)
    assert report["mutability"]["checked"] == 1


def test_a_skeleton_that_declares_nothing_still_counts_the_truth():
    abi = [TRANSFER, function("f", outputs=["uint256"]), event("E")]
    for nothing in (None, []):
        report = score(abi, nothing)
        assert pick(report["functions"], "pred", "gt", "recall") == (0, 2, 0.0)
        assert pick(report["returns"], "pred", "gt") == (0, 2)
        assert pick(report["events"], "pred", "gt") == (0, 1)


def test_struct_and_legacy_types_are_compared_by_canonical_type():
    components = params("uint", "bytes32[]")
    old = {**function("f"), "inputs": [{"type": "tuple[]", "components": components}]}
    new = {**old, "inputs": [{"type": "tuple[]", "components": params("uint256", "bytes32[]")}]}
    assert score([old], [new])["functions"]["tp"] == 1


def test_event_needs_matching_indexed_flags_separately():
    truth = [event("E", "address", "uint256", indexed=[1]), event("Hidden", anonymous=True)]
    report = score(truth, [event("E", "address", "uint256", indexed=[0])])
    assert pick(report["events"], "tp", "gt", "indexed_exact") == (1, 1, 0)


# --- agreement with the analysis --------------------------------------------


def layout(*variables):
    types = {
        "t_uint": {"encoding": "inplace", "numberOfBytes": "32"},
        "t_map": {"encoding": "mapping", "numberOfBytes": "32"},
    }
    return {"storage": [{"slot": str(s), "type": t} for s, t in variables], "types": types}


def analysis(events=(), slots=()):
    return {
        "dispatch": {"events": [{"topic0": t, "log_arity": n} for t, n in events]},
        "symbolic": {"storage_slots": [{"slot": hex(s), "is_mapping": m} for s, m in slots]},
    }


def consistency(*args):
    report = skeleton_abi.summarize_consistency(skeleton_abi.score_consistency(*args))
    return tuple(pick(report[name], "consistent", "checked") for name in ("events", "slots"))


def test_consistency_checks_topic_counts_and_slots():
    topic = keccak256_hex("E(address,uint256)")
    found = analysis([(topic, 2)], [(0, False), (1, True)])
    good_abi = [event("E", "address", "uint256", indexed=[0])]
    assert consistency(found, good_abi, layout((0, "t_uint"), (1, "t_map"))) == ((1, 1), (2, 2))

    bad_abi = [event("E", "address", "uint256")]
    swapped = layout((0, "t_map"), (1, "t_uint"))
    assert consistency(found, bad_abi, swapped) == ((0, 1), (0, 2))
    assert consistency(found, [event("Invented")], None) == ((0, 1), (0, 2))


def test_consistency_allows_what_solidity_cannot_express():
    topic = keccak256_hex("E(address)")
    both = analysis([(topic, 1), (topic, 2)], [(0, False), (0, True), (1 << 200, False)])
    abi = [event("E", "address", indexed=[0])]
    assert consistency(both, abi, layout((0, "t_uint"))) == ((1, 1), (1, 1))
    assert consistency({}, [], layout()) == ((0, 0), (0, 0))


@pytest.mark.parametrize(
    ("right", "wrong", "unknown", "expected"),
    [
        (1, 3, 0, 1),
        (2, 2, 0, 0),  # half is not most
        (0, 3, 0, 0),  # too few to tell a pattern
        (0, 4, 0, 1),
        (4, 0, 9, 0),  # what the ABI lacks is not wrong
        (0, 3, 9, 0),
        (4, 5, 9, 1),
    ],
)
def test_contracts_with_mostly_wrong_returns(right, wrong, unknown, expected):
    # Both kinds of wrong: another encoding, and a result where there is none. `bytes32` is encoded
    # like `uint256`, so that is right.
    declared = [("bytes32", "uint256")] * right + [("bool", "string")] * wrong
    declared[-1] = ("", "string") if wrong else declared[-1]
    truth = [function(f"f{n}", (), [t] if t else []) for n, (t, _) in enumerate(declared)]
    skeleton = [function(f"f{n}", (), [t]) for n, (_, t) in enumerate(declared)]
    skeleton += [function(f"g{n}", (), ["string"]) for n in range(unknown)]
    counts = skeleton_abi.score_interface(truth, skeleton)
    report = skeleton_abi.summarize_interface(counts + counts)
    assert report["returns"]["mostly_wrong_contracts"] == 2 * expected


def test_counts_of_several_contracts_add_up():
    counts = Counter()
    for skeleton in ([TRANSFER], []):
        counts.update(skeleton_abi.score_interface([TRANSFER], skeleton))
    report = skeleton_abi.summarize_interface(counts)
    assert pick(report["functions"], "tp", "pred", "gt", "recall") == (1, 1, 2, 0.5)


def test_only_labels_that_an_abi_has_are_summarized():
    old = {"type": "function", "name": "f", "inputs": [], "outputs": [], "constant": True}
    skeleton = [{**old, "stateMutability": "view"}]
    known = skeleton_abi.score_interface([old], skeleton)
    unknown = skeleton_abi.score_interface([old], skeleton, labels=False)
    counts = known + unknown + unknown
    assert counts["tp_functions"] == 3
    # One contract has labels, which would not be anonymous if a group needs two.
    assert skeleton_abi.summarize_interface(counts, 1)["mutability"] == {"exact": 1, "checked": 1}
    assert skeleton_abi.summarize_interface(counts, 2)["mutability"] == {"exact": 0, "checked": 0}
    said = skeleton_abi.score_interface([{**old, "payable": False}], skeleton, labels=False)
    assert said["mutability_exact"] == said["mutability_checked"] == 1
