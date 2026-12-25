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


def test_counts_of_several_contracts_add_up():
    counts = Counter()
    for skeleton in ([TRANSFER], []):
        counts.update(skeleton_abi.score_interface([TRANSFER], skeleton))
    report = skeleton_abi.summarize_interface(counts)
    assert pick(report["functions"], "tp", "pred", "gt", "recall") == (1, 1, 2, 0.5)
