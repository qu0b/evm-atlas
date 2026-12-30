"""Tests for the comparison of two engine builds on the same contracts."""

import json
import sqlite3
import stat
import subprocess
import sys
import tempfile
from contextlib import nullcontext

import pytest
import zstandard

from evm_atlas import cli, eval_loop
from evm_atlas.cli import format_eval_summary
from evm_atlas.compare import (
    Facts,
    _untransferred,
    chance_of_so_few,
    compare_engines,
    contract_facts,
    format_comparison,
    type_facts,
    verdict,
)
from evm_atlas.eval_loop import (
    ContractEvalResult,
    evaluate_contract,
    evaluate_store,
    keccak256_hex,
    score_store,
)
from evm_atlas.split import MIN_BLIND_STRATUM, mark_split

NAMES = ("alpha", "beta", "gamma")
SELECTORS = {name: keccak256_hex(f"{name}()")[:10] for name in NAMES}
# An engine that reads what it finds from a file: codehash -> [functions, slots].
ENGINE = """#!{python} -I
import json, sqlite3, sys
assert sys.argv[1] == "reanalyze"
conn = sqlite3.connect(sys.argv[3])
found = json.load(open({found!r}))
{extra}
for (codehash,) in conn.execute("SELECT codehash FROM bytecodes").fetchall():
    functions, slots = found.get(codehash, found["*"])
    report = {{
        "engine": {{"fingerprint": sys.argv[0]}},
        "dispatch": {{"functions": [{{"selector": s, "mutability": m}} for s, m in functions]}},
        "symbolic": {{"storage_slots": [{{"slot": hex(s), "is_mapping": False}} for s in slots]}},
    }}
    conn.execute("UPDATE bytecodes SET analysis_json = ? WHERE codehash = ?", (json.dumps(report), codehash))
conn.commit()
"""


def functions(*names, label="view", extra=()):
    return [[SELECTORS[name], label] for name in names] + [[s, label] for s in extra]


def engine(path, found, extra=""):
    truth = path.with_suffix(".json")
    truth.write_text(json.dumps({"*": [functions(*NAMES), [0, 1]], **found}))
    path.write_text(ENGINE.format(python=sys.executable, found=str(truth), extra=extra))
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def add(db, number, version="0.8.20", name="Token"):
    abi = [{"type": "function", "name": n, "inputs": [], "stateMutability": "view"} for n in NAMES]
    types = {"t_uint256": {"encoding": "inplace", "numberOfBytes": "32", "label": "uint256"}}
    storage = [{"label": f"v{i}", "slot": str(i), "offset": 0, "type": "t_uint256"} for i in (0, 1)]
    sources = {"storageLayout": {"storage": storage, "types": types}}
    codehash = f"0x{number:064x}"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS bytecodes (codehash TEXT PRIMARY KEY, analysis_json TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS verified_ground_truth (codehash TEXT PRIMARY KEY, "
        "contract_name TEXT, compiler_version TEXT, abi_json TEXT, sources_json TEXT)"
    )
    conn.execute("INSERT INTO bytecodes VALUES (?, '{}')", (codehash,))
    row = (codehash, name, version, json.dumps(abi), json.dumps(sources))
    conn.execute("INSERT INTO verified_ground_truth VALUES (?, ?, ?, ?, ?)", row)
    conn.commit()
    conn.close()
    return codehash


def catalog(path, split, numbers, **kwargs):
    mark_split(path, split)
    return path, [add(path, number, **kwargs) for number in numbers]


def test_a_verdict_needs_both_counts_and_names():
    def facts(right, wrong, *faults):
        return Facts(right, wrong, 9, frozenset(faults))

    assert verdict(facts(3, 1), facts(3, 1)) is None
    assert verdict(facts(3, 1), facts(4, 1)) == verdict(facts(3, 1), facts(3, 0)) == "better"
    assert verdict(facts(3, 1), facts(2, 1)) == verdict(facts(3, 1), facts(3, 2)) == "worse"
    assert verdict(facts(3, 1), facts(4, 2)) == verdict(facts(3, 1), facts(2, 0)) == "mixed"
    # One lost, another one found: every count stays.
    assert verdict(facts(3, 1, "missed a"), facts(3, 1, "missed b")) == "mixed"


def test_storage_and_operations_are_facts_too():
    storage = {
        "counts": {
            "access_checked": 5,
            "missed_writes": 1,
            "extra_writes": 1,
            **{"gt_namespaces": 4, "found_namespaces": 2},
            **{"pred_namespaces": 3, "correct_namespaces": 2},
            # Three slots of one array.
            **{"gt_values": 2, "found_values": 1, "pred_values": 4, "correct_values": 3},
        },
        "missed_writes": ["0x1"],
        "extra_writes": ["0x2"],
        "missed_namespaces": ["0x8", "0x9"],
        "extra_namespaces": ["0x7"],
        "unattainable_values": ["0x3"],
        "extra_values": ["0x4"],
    }
    code = {
        "counts": {
            **{"contracts": 1, "undecided": 3, "misplaced_events": 1, "misplaced_functions": 2},
            **{"tp_call": 1, "pred_call": 1, "gt_call": 1, "pred_create": 1, "gt_selfdestruct": 1},
        },
        "missed_operations": ["selfdestruct"],
        "extra_operations": ["create"],
    }
    result = ContractEvalResult("0x", "C", "0.8.20", 0, 0, 0, storage=storage, code=code)
    facts = contract_facts(result)
    assert facts["writes"] == Facts(3, 2, 5, {"missed 0x1", "extra 0x2"})
    assert facts["namespaces"] == Facts(2, 1, 4, {"missed 0x8", "missed 0x9", "extra 0x7"})
    assert facts["values"] == Facts(1, 1, 2, {"unattainable 0x3", "extra 0x4"})
    assert facts["operations"] == Facts(1, 4, 2, {"missed selfdestruct", "extra create"})
    unknown = contract_facts(ContractEvalResult("0x", "C", "0.8.20", 0, 0, 0))
    assert {"mappings", "values", "writes", "operations"}.isdisjoint(unknown)


@pytest.mark.parametrize(("version", "wrong"), [("0.8.3", 0), ("0.8.4", 1)])
def test_an_error_is_only_wrong_if_an_abi_could_list_it(version, wrong):
    analysis = {"symbolic": {"revert_selectors": ["0x12345678"]}}
    before, after = (
        contract_facts(evaluate_contract([], report, compiler_version=version)[0])["errors"]
        for report in ({}, analysis)
    )
    assert (before.wrong, after.wrong) == (0, wrong)
    assert verdict(before, after) == ("worse" if wrong else None)


def test_facts_are_counted_and_a_loss_is_not_hidden_by_a_gain(tmp_path):
    db, (better, worse, swapped, same) = catalog(tmp_path / "dev.db", "dev", range(4))
    before = engine(
        tmp_path / "before",
        {
            better: [functions("alpha", "beta"), [0, 1]],
            swapped: [functions("alpha", "beta"), [0]],
        },
    )
    after = engine(
        tmp_path / "after",
        {
            worse: [functions("alpha", "beta"), [0, 1, 7]],
            swapped: [functions("alpha", "gamma"), [1]],
        },
    )
    report = compare_engines(before, after, [db])
    result = report["catalogs"]["dev: dev.db"]
    assert (result["contracts"], result["reports"]["changed"]) == (4, 3)
    assert result["reports"]["fields"] == {"dispatch.functions": 3, "symbolic.storage_slots": 2}
    selectors = result["metrics"]["selectors"]
    assert (selectors["right"], selectors["wrong"], selectors["total"]) == (
        [10, 10],
        [0, 0],
        [12, 12],
    )
    assert selectors["contracts"] == {"better": 1, "worse": 1, "mixed": 1}
    values = result["metrics"]["values"]
    assert (values["right"], values["wrong"], values["total"]) == ([7, 7], [0, 1], [8, 8])
    assert values["contracts"] == {"better": 0, "worse": 1, "mixed": 1}
    assert values["precision"] == [1.0, 0.875]
    changes = {(c["codehash"], c["metric"]): c for c in result["changes"]}
    assert same not in {codehash for codehash, _ in changes}
    assert changes[swapped, "values"]["now"] == ["missed 0x0"]
    # Nothing in the code shows slot 1, so `eval` does not call it missed. It is lost all the same.
    assert changes[swapped, "values"]["no_longer"] == ["unattainable 0x1"]
    assert changes[worse, "values"]["now"] == ["extra 0x7"]
    assert [(f["finding"], f["metric"], f["contracts"]) for f in report["findings"]] == [
        ("worse", "mutability", 1),
        ("worse", "selectors", 2),
        ("worse", "values", 2),
    ]
    text = format_comparison(report)
    assert "| selectors | 10 | 0 | 1.0000 | 0.8333 | 1 / 1 / 1 |" in text
    assert "| solidity 0.8: values | 7 | 0 → 1 | 1.0000 → 0.8750 | 0.8750 | 0 / 1 / 1 |" in text
    assert "- WORSE in dev: dev.db, values: 2 (solidity 0.8 2)" in text
    lost = "right 1 → 1, wrong 0 → 0: now missed 0x0; no longer unattainable 0x1"
    assert f"  - {swapped[:14]} Token, {lost}" in text


def test_what_cannot_be_judged_is_named(tmp_path):
    """Two of three contracts have no layout, as those of Vyper. Their reports lose a variable, and no score sees it."""
    db, hashes = catalog(tmp_path / "dev.db", "dev", range(3))
    conn = sqlite3.connect(db)
    for codehash in hashes[:2]:
        conn.execute(
            "UPDATE verified_ground_truth SET sources_json = '{}' WHERE codehash = ?", (codehash,)
        )
    conn.commit()
    conn.close()
    before = engine(tmp_path / "before", {})
    after = engine(tmp_path / "after", {h: [functions(*NAMES), [0]] for h in hashes[:2]})
    report = compare_engines(before, after, [db])
    result = report["catalogs"]["dev: dev.db"]
    assert not report["findings"] and result["metrics"]["values"]["judged"] == 1
    assert result["metrics"]["selectors"]["judged"] == 3
    text = format_comparison(report)
    assert "NOT JUDGED: storage of 2 contracts" in text
    assert "NOT JUDGED: operations of 3 contracts" in text
    assert "`symbolic.storage_slots` 2" in text and "worse in what is judged" in text


def test_labels_are_compared_by_function(tmp_path):
    db, (first, second) = catalog(tmp_path / "dev.db", "dev", range(2))
    wrong = functions("alpha", label="nonpayable") + functions("beta", "gamma")
    other = functions("beta", label="nonpayable") + functions("alpha", "gamma")
    before = engine(tmp_path / "before", {first: [wrong, [0, 1]], second: [wrong, [0, 1]]})
    after = engine(tmp_path / "after", {second: [other, [0, 1]]})
    labels = compare_engines(before, after, [db])["catalogs"]["dev: dev.db"]["metrics"][
        "mutability"
    ]
    assert (labels["right"], labels["wrong"], labels["total"]) == ([4, 5], [2, 1], [6, 6])
    assert labels["contracts"] == {"better": 1, "worse": 0, "mixed": 1}


def label(db, answers, contracts=None):
    """Store what solc accepts, for the first of the contracts."""
    labels = json.dumps({SELECTORS[name]: answer for name, answer in answers.items()})
    with sqlite3.connect(db) as conn:
        conn.execute(
            "UPDATE verified_ground_truth SET sources_json = "
            "json_set(sources_json, '$.strictestLabels', json(?)) WHERE codehash IN "
            "(SELECT codehash FROM verified_ground_truth ORDER BY codehash LIMIT ?)",
            (labels, -1 if contracts is None else contracts),
        )


@pytest.mark.parametrize(
    ("answers", "verdict", "right", "wrong"),
    [
        # An ABI says `view` for the getter of a constant, so an engine that sees the constant looks worse.
        ({}, "worse", [3, 2], [0, 1]),
        ({"alpha": ["pure", ""]}, "better", [2, 3], [1, 0]),
        # Nobody knows whether the body needs `view` here, so somebody has to look.
        ({"alpha": ["view", "immutable"]}, "worse", [3, 2], [0, 0]),
        # This one reads something.
        ({"alpha": ["view", "check"]}, "worse", [3, 2], [0, 1]),
    ],
)
def test_a_stricter_label_is_judged_by_the_compiler(tmp_path, answers, verdict, right, wrong):
    dev, _ = catalog(tmp_path / "dev.db", "dev", [1])
    if answers:
        label(dev, answers)
    stricter = functions("alpha", label="pure") + functions("beta", "gamma")
    before, after = engine(tmp_path / "a", {}), engine(tmp_path / "b", {"*": [stricter, [0, 1]]})
    report = compare_engines(before, after, [dev])
    mutability = report["catalogs"]["dev: dev.db"]["metrics"]["mutability"]
    assert (mutability["right"], mutability["wrong"]) == (right, wrong)
    assert [verdict for verdict, count in mutability["contracts"].items() if count] == [verdict]


FEW, ENOUGH = MIN_BLIND_STRATUM - 1, MIN_BLIND_STRATUM


@pytest.mark.parametrize(
    ("split", "checked", "contracts", "line"),
    [
        ("dev", 2, 3, "1 contracts, with 1 of the 3 → 2 of the 6 wrong labels"),
        ("dev", 0, 2, "2 contracts, with 2 of the 2 → 4 of the 4 wrong labels"),
        ("dev", 2, 2, None),
        # The wrong labels of a few blind contracts stay unknown, on either side.
        ("holdout", FEW, FEW + ENOUGH, f"{ENOUGH} contracts"),
        ("holdout", ENOUGH, FEW + ENOUGH, f"{FEW} contracts"),
        (
            "holdout",
            ENOUGH,
            2 * ENOUGH,
            f"{ENOUGH} contracts, with {ENOUGH} of the {2 * ENOUGH} → {2 * ENOUGH} of the {4 * ENOUGH} wrong labels",
        ),
    ],
)
def test_the_table_says_how_many_labels_only_the_abi_judges(
    tmp_path, split, checked, contracts, line
):
    """A script had ended early, and nobody saw how much was still judged by the ABI."""
    db, hashes = catalog(tmp_path / "catalog.db", split, range(contracts))
    label(db, {name: ["view", "check"] for name in NAMES}, checked)
    # One without a single label that could be judged, as from before solc 0.4.
    add(db, 1000, name="Old")
    old = json.dumps([{"type": "function", "name": "alpha", "inputs": []}])
    with sqlite3.connect(db) as conn:
        conn.execute(
            "UPDATE verified_ground_truth SET abi_json = ? WHERE contract_name = 'Old'", (old,)
        )
        conn.execute(
            "UPDATE verified_ground_truth SET compiler_version = '0.2.0' WHERE contract_name = 'Old'"
        )
    one = functions("alpha", label="nonpayable") + functions("beta", "gamma")
    two = functions("alpha", "beta", label="nonpayable") + functions("gamma")
    before = engine(tmp_path / "before", {"*": [one, [0, 1]]})
    after = engine(tmp_path / "after", {"*": [two, [0, 1]]})
    text = format_comparison(compare_engines(before, after, [db]))
    found = [row for row in text.splitlines() if row.startswith("BY THE ABI ONLY")]
    assert found == ([f"BY THE ABI ONLY: mutability of {line}"] if line else [])


def test_labels_of_a_few_blind_contracts_are_not_counted(tmp_path):
    few, enough = MIN_BLIND_STRATUM - 1, MIN_BLIND_STRATUM
    for number, contracts in enumerate((few, enough)):
        db, _ = catalog(tmp_path / f"{number}.db", "holdout", range(1, 2 * MIN_BLIND_STRATUM))
        label(db, {"alpha": ["pure", ""]}, contracts)
        with sqlite3.connect(db) as conn:
            found = [
                {"selector": SELECTORS["alpha"], "mutability": "view"}
            ]  # too loose, not unproven
            conn.execute(
                "UPDATE bytecodes SET analysis_json = ?",
                (json.dumps({"dispatch": {"functions": found}}),),
            )
        report = evaluate_store(db)
        text = format_eval_summary(report)
        assert report["mutability"].get("by_compiler") == (enough if contracts == enough else None)
        assert (f", {enough} of them judged by the compiler" in text) == (contracts == enough)
        assert ("and 0 are stricter than anything proves" in text) == (contracts == enough)


def test_engines_and_catalogs_are_analyzed_side_by_side(tmp_path):
    """A whole catalog takes each engine minutes, on a single core."""
    dev, _ = catalog(tmp_path / "dev.db", "dev", range(2))
    holdout, _ = catalog(tmp_path / "holdout.db", "holdout", range(10, 12))
    # Each of the four runs says that it is there, and waits for the other three.
    meet = (
        f"import pathlib, time, uuid\nroom = pathlib.Path({str(tmp_path / 'room')!r})\n"
        "room.mkdir(exist_ok=True)\n(room / uuid.uuid4().hex).touch()\n"
        "until = time.monotonic() + 60\nwhile len(list(room.iterdir())) < 4:\n"
        "    assert time.monotonic() < until\n    time.sleep(0.01)"
    )
    engines = [engine(tmp_path / name, {}, extra=meet) for name in ("before", "after")]
    report = compare_engines(*engines, [dev, holdout])
    assert [(name, c["contracts"]) for name, c in report["catalogs"].items()] == [
        ("dev: dev.db", 2),
        ("blind: holdout.db", 2),
    ]


@pytest.mark.parametrize("failing", ["before", "after"])
def test_an_engine_that_fails_leaves_no_copy_behind(tmp_path, monkeypatch, failing):
    db, _ = catalog(tmp_path / "dev.db", "dev", range(2))
    copies = tmp_path / "copies"
    copies.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(copies))
    extra = {name: "import time\ntime.sleep(0.3)" for name in ("before", "after")}
    extra[failing] = "sys.exit(3)"
    engines = [engine(tmp_path / name, {}, extra=text) for name, text in extra.items()]
    with pytest.raises(subprocess.CalledProcessError, match="exit status 3"):
        compare_engines(*engines, [db])
    assert not list(copies.iterdir())


def test_both_engines_see_the_contracts_of_the_start(tmp_path):
    """The first engine takes a while, and somebody adds a contract to the shared catalog meanwhile."""
    db, _ = catalog(tmp_path / "dev.db", "dev", range(3))
    other, _ = catalog(tmp_path / "other.db", "dev", range(10, 12))
    grow = "\n".join(
        f"shared = sqlite3.connect({str(path)!r})\n"
        "shared.execute(\"INSERT INTO bytecodes VALUES (hex(randomblob(8)), '{}')\")\n"
        "shared.execute(\"INSERT INTO verified_ground_truth SELECT codehash, 'New', '0.8.20', '[]', '{}' "
        "FROM bytecodes WHERE codehash NOT LIKE '0x%' ON CONFLICT DO NOTHING\")\nshared.commit()"
        for path in (db, other)
    )
    before = engine(tmp_path / "before", {}, extra=grow)
    report = compare_engines(before, engine(tmp_path / "after", {}), [db, other])
    assert [c["contracts"] for c in report["catalogs"].values()] == [3, 2]
    assert not report["findings"]
    for path, contracts in ((db, 5), (other, 4)):  # one more per run of the first engine
        conn = sqlite3.connect(path)
        assert conn.execute("SELECT count(*) FROM bytecodes").fetchone() == (contracts,)
        conn.close()


def test_an_engine_is_not_compared_with_itself(tmp_path):
    db, _ = catalog(tmp_path / "dev.db", "dev", range(1))
    before = engine(tmp_path / "before", {})
    copy = tmp_path / "after"
    copy.write_bytes(before.read_bytes())
    with pytest.raises(ValueError, match="the same program"):
        compare_engines(before, copy, [db])


def test_catalogs_are_told_apart_and_have_to_exist(tmp_path):
    db, _ = catalog(tmp_path / "dev.db", "dev", range(1))
    (tmp_path / "more").mkdir()
    twin, _ = catalog(tmp_path / "more" / "dev.db", "dev", range(1))
    engines = engine(tmp_path / "before", {}), engine(tmp_path / "after", {}, extra="pass")
    with pytest.raises(ValueError, match="different names"):
        compare_engines(*engines, [db, twin])
    with pytest.raises(FileNotFoundError):
        compare_engines(*engines, [tmp_path / "typo.db"])
    assert not (tmp_path / "typo.db").exists()


@pytest.mark.parametrize(
    ("dev", "blind", "chance"),
    [(0, 0, 1.0), (4, 0, 1 / 16), (5, 0, 1 / 32), (6, 1, 1 / 16), (8, 1, 10 / 512), (0, 9, 1.0)],
)
def test_chance_of_a_gain_that_only_dev_has(dev, blind, chance):
    assert chance_of_so_few(dev, 100, blind, 100) == pytest.approx(chance)


def test_a_change_can_make_every_contract_better():
    """The number of ways to split 12,000 contracts has 3,600 digits and fits into no float."""
    assert 0.5 < chance_of_so_few(6000, 6000, 6000, 6000) < 0.51
    assert chance_of_so_few(6000, 6000, 5700, 6000) < 0.01
    assert chance_of_so_few(6000, 6000, 0, 6000) == 0.0


def test_a_small_holdout_misses_more_by_chance():
    assert chance_of_so_few(5, 1000, 0, 100) == pytest.approx((10 / 11) ** 5)


@pytest.mark.parametrize(("gained", "transfers"), [(4, True), (5, False)])
def test_a_gain_that_the_holdout_lacks_is_a_finding(tmp_path, capsys, gained, transfers):
    dev, hashes = catalog(tmp_path / "dev.db", "dev", range(20))
    blind, _ = catalog(tmp_path / "blind.db", "holdout", range(100, 120))
    before = engine(tmp_path / "before", {h: [functions("alpha"), [0, 1]] for h in hashes[:gained]})
    after = engine(tmp_path / "after", {})
    command = [
        "compare",
        "--before",
        str(before),
        "--after",
        str(after),
        "--db",
        str(dev),
        str(blind),
    ]
    assert cli.main(command) == (0 if transfers else 1)
    printed = capsys.readouterr().out
    assert "**dev: dev.db**, 20 contracts" in printed and "**blind: blind.db**, 20" in printed
    assert (
        "NO TRANSFER of selectors: 5 dev contracts are better and 0 blind ones" in printed
    ) != transfers
    assert ("No contract got worse in what is judged." in printed) == transfers


def test_a_blind_catalog_shows_only_sums(tmp_path, capsys):
    """Contracts of the holdout get worse, one of them in a family with too few to stay anonymous."""
    blind, hashes = catalog(tmp_path / "blind.db", "holdout", range(100, 110), name="Secret")
    rare = add(blind, 200, version="0.5.17", name="Secret")
    before = engine(tmp_path / "before", {})
    lost = {h: [functions("alpha", extra=["0xdeadbeef"]), [1]] for h in (hashes[0], rare)}
    after = engine(tmp_path / "after", lost)
    command = ["compare", "--before", str(before), "--after", str(after), "--db", str(blind)]
    assert cli.main(command) == 1
    text = capsys.readouterr().out
    assert cli.main([*command, "--json"]) == 1
    printed = capsys.readouterr().out
    report = json.loads(printed)
    result = report["catalogs"]["blind: blind.db"]
    assert result["blind"] and "changes" not in result
    assert result["metrics"]["selectors"]["right"] == [33, 29]
    assert result["metrics"]["selectors"]["wrong"] == [0, 2]
    # The family with one contract is pooled with the other one, or a subtraction would show it.
    assert list(result["strata"]) == ["other"]
    assert "WORSE in blind: blind.db, selectors: 2 (other 2)" in text
    for shown in (text, printed):
        for secret in ("Secret", rare[2:], hashes[0][2:], "deadbeef", SELECTORS["beta"], "0.5"):
            assert secret not in shown


def test_metrics_of_a_few_blind_contracts_are_left_out(tmp_path):
    """Four contracts of the holdout have a layout, so their storage would be about single contracts."""
    blind, hashes = catalog(tmp_path / "blind.db", "holdout", range(100, 110))
    conn = sqlite3.connect(blind)
    conn.executemany(
        "UPDATE verified_ground_truth SET sources_json = '{}' WHERE codehash = ?",
        [(h,) for h in hashes[4:]],
    )
    conn.commit()
    engines = (
        engine(tmp_path / "before", {}),
        engine(tmp_path / "after", {hashes[0]: [functions(*NAMES), [0]]}),
    )

    def metrics():
        return compare_engines(*engines, [blind])["catalogs"]["blind: blind.db"]["metrics"]

    assert "selectors" in metrics() and "values" not in metrics()
    layout = json.dumps({"storageLayout": {"storage": [], "types": {}}})
    whole = conn.execute(
        "SELECT sources_json FROM verified_ground_truth WHERE codehash = ?", (hashes[0],)
    ).fetchone()[0]
    assert layout != whole
    conn.execute(
        "UPDATE verified_ground_truth SET sources_json = ? WHERE codehash = ?", (whole, hashes[4])
    )
    conn.commit()
    conn.close()
    assert metrics()["values"]["contracts"]["worse"] == 1


@pytest.mark.parametrize(
    ("dev", "blind", "transfers"),
    [
        # Contracts that are judged, and those that got better.
        ((300, 10), None, True),
        ((1000, 40), (100, 4), True),
        ((100, 20), (1000, 20), False),
        ((1000, 20), (1000, 4), False),
    ],
)
def test_only_judged_contracts_can_show_that_a_gain_does_not_transfer(dev, blind, transfers):
    def catalog(is_blind, counts):
        metrics = {"selectors": (1000, 0)} | ({"values": counts} if counts else {})
        sums = {m: {"judged": n, "contracts": {"better": k}} for m, (n, k) in metrics.items()}
        return {"blind": is_blind, "contracts": 1000, "metrics": sums}

    findings = list(_untransferred([catalog(False, dev), catalog(True, blind)]))
    assert [f["metric"] for f in findings] == ([] if transfers else ["values"])


def test_labels_that_an_abi_does_not_have_are_not_judged():
    get = {"type": "function", "name": "get", "inputs": [], "outputs": [], "constant": True}
    said = {**get, "name": "refuse", "payable": False}

    def labels(abi, code):
        selectors = [keccak256_hex(f"{item['name']}()")[:10] for item in abi]
        functions = [{"selector": selector, "mutability": "view"} for selector in selectors]
        result, _ = evaluate_contract(
            abi, {"dispatch": {"functions": functions}}, compiler_version="0.3.6", code=code
        )
        return contract_facts(result).get("mutability")

    # This code asks for the value, so `get` may refuse it.
    asks, asks_not = b"\x34\x00", b"\x33\x00"
    assert labels([get], asks) is None
    assert labels([get, said], asks) == Facts(1, 0, 1)
    wrong = frozenset({f"{keccak256_hex('get()')[:10]} view for payable"})
    assert labels([get, said], asks_not) == Facts(1, 1, 2, wrong)
    assert labels([], asks) == Facts()


def test_processes_score_a_large_catalog_like_a_single_one(tmp_path, monkeypatch):
    catalogs = []
    for split in ("dev", "holdout"):
        db, _ = catalog(tmp_path / f"{split}.db", split, range(MIN_BLIND_STRATUM))
        # There are enough of 0.5 to be published, but not in any part. The others are only a stratum together.
        for start, version, count in (
            (100, "0.5.17", MIN_BLIND_STRATUM),
            (200, "0.4.26", MIN_BLIND_STRATUM - 1),
            (300, "0.6.12", MIN_BLIND_STRATUM - 1),
        ):
            for number in range(count):
                add(db, start + number, version=version)
        catalogs.append(db)
    whole = [evaluate_store(db) for db in catalogs]
    assert set(whole[1]["by_stratum"]) == {"other", "solidity 0.5", "solidity 0.8"}

    monkeypatch.setattr(eval_loop, "_CONTRACTS_AT_ONCE", MIN_BLIND_STRATUM - 1)
    assert [evaluate_store(db) for db in catalogs] == whole


def test_contracts_that_others_add_meanwhile_change_no_score(tmp_path, monkeypatch):
    db, codehashes = catalog(tmp_path / "dev.db", "dev", range(10, 20))
    asked = []

    class Pool(nullcontext):
        def __init__(self, processes, context):
            super().__init__(self)

        def map(self, score, ranges):
            asked.extend(ranges)
            for number in (1, 99):  # in front of all others and behind them
                add(db, number)
            return map(score, ranges)

    monkeypatch.setattr(eval_loop, "ProcessPoolExecutor", Pool)
    monkeypatch.setattr(eval_loop, "_CONTRACTS_AT_ONCE", 3)
    _, scored = score_store(db)
    assert len(asked) == 4
    assert [contract.result.codehash for contract in scored] == codehashes


def types_of(right=(), wrong=(), unknown=(), words="parameters"):
    """A report of `evm-eval types` about functions with these selectors. `wrong`: with their types."""
    counts = {"declared": len(right) + len(wrong) + len(unknown)}
    counts |= {"right": len(right), "wrong": len(wrong)}
    problems = [("wrong_type", *found) for found in wrong]
    problems += [("unknown_type", selector, "?", "bool") for selector in unknown]
    names = ("problem", "selector", "inferred", "declared")
    differences = [dict(zip(names, p, strict=True)) | {"words": words} for p in problems]
    nothing = {"declared": 0, "right": 0, "wrong": 0}
    empty = {"parameters": nothing, "results": nothing}
    return {**empty, words: counts, "differences": differences}


def test_a_function_with_types_is_right_or_wrong_or_not_all_known():
    def judge(before, after):
        return verdict(*(type_facts(report)["parameters"] for report in (before, after)))

    wrong = ("0x02", "uint8", "bool")
    facts = type_facts(types_of(right=["0x01"], wrong=[wrong], unknown=["0x03", "0x03"]))
    assert facts == {
        "parameters": Facts(1, 1, 4, frozenset({"wrong 0x02 uint8 for bool", "unknown 0x03"}))
    }
    assert type_facts(types_of()) == {}  # nothing to judge, so it says nothing about a gain either

    known, unknown = types_of(right=["0x01"]), types_of(unknown=["0x01"])
    assert (judge(unknown, known), judge(known, unknown)) == ("better", "worse")
    assert judge(unknown, types_of(wrong=[("0x01", "uint8", "bool")])) == "worse"
    # As many as before, but not the same ones.
    traded = types_of(right=["0x02"], unknown=["0x01"])
    assert judge(types_of(right=["0x01"], unknown=["0x02"]), traded) == "mixed"
    # Another word of the function is open now. Nobody counts those.
    assert judge(unknown, types_of(unknown=["0x01", "0x01"])) is None


SCORER = """#!{python} -I
import json, sys
assert sys.argv[1:] == ["types", "--jobs", "2"]
found = {found!r}
for line in sys.stdin:
    contract = json.loads(line)
    assert contract["bytecode"] == "0x00" and len(contract["functions"]) == 3
    codehash = contract["codehash"]
    report = {{"codehash": codehash, "engine": {engine!r}, **found.get(codehash, found["*"])}}
    print(json.dumps(report))
"""


def scorer(path, found, engine):
    path.write_text(SCORER.format(python=sys.executable, found=found, engine=str(engine)))
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_a_rule_for_types_that_only_helps_dev_is_a_finding(tmp_path, capsys):
    dev, codehashes = catalog(tmp_path / "dev.db", "dev", range(20))
    blind, hidden = catalog(tmp_path / "holdout.db", "holdout", range(100, 120))
    for db in (dev, blind):
        conn = sqlite3.connect(db)
        conn.execute("ALTER TABLE bytecodes ADD COLUMN bytecode_zstd BLOB")
        conn.execute("ALTER TABLE verified_ground_truth ADD COLUMN compiler TEXT")
        code = zstandard.ZstdCompressor().compress(b"\0")
        conn.execute("UPDATE bytecodes SET bytecode_zstd = ?", (code,))
        conn.commit()
        conn.close()
    known, unknown = types_of(right=["0x01"]), types_of(unknown=["0x01"])
    lost, hidden_loss = codehashes[9], hidden[0]
    before = {"*": unknown, lost: known, hidden_loss: known}
    after = {"*": unknown, **dict.fromkeys(codehashes[:9], known)}
    after |= dict.fromkeys((lost, hidden_loss), types_of(wrong=[("0x01", "uint8", "bool")]))

    old, new = (engine(tmp_path / name, {}, extra=f"# {name}") for name in ("old", "new"))
    command = ["compare", "--before", str(old), "--after", str(new), "--db", str(dev), str(blind)]
    assert cli.main(command) == 0
    printed = capsys.readouterr().out
    assert "NOT JUDGED: inferred types of parameters and results" in printed

    one, other = scorer(tmp_path / "one", before, old), scorer(tmp_path / "other", after, new)
    assert cli.main([*command, "--scorers", str(one), str(other)]) == 1
    printed = capsys.readouterr().out
    assert "inferred types" not in printed
    assert (
        "| parameters | 1 → 9 | 0 → 1 | 1.0000 → 0.9000 | 0.0500 → 0.4500 | 9 / 1 / 0 |" in printed
    )
    assert (
        "| parameters | 1 → 0 | 0 → 1 | 1.0000 → 0.0000 | 0.0500 → 0.0000 | 0 / 1 / 0 |" in printed
    )
    assert "- NO TRANSFER of parameters: 9 dev contracts are better and 0 blind ones" in printed
    # The holdout lost one as well, and nobody learns more than that.
    assert printed.count("- WORSE in ") == 2
    assert printed.count("now wrong 0x01 uint8 for bool") == printed.count("Token") == 1

    with pytest.raises(ValueError, match="both engines are the same program"):
        compare_engines(old, new, [dev], [one, one])
    with pytest.raises(ValueError, match="another engine than the build that it stands for"):
        compare_engines(old, new, [dev], [other, one])
