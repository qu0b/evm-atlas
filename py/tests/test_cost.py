"""Analysis cost: what is measured per process, how failures count, and what a holdout reveals."""

import json
import sqlite3

import pytest
import zstandard

from evm_atlas import cli
from evm_atlas.cost import Cost, measure, measure_costs, summarize_costs
from evm_atlas.split import mark_split

SLOW, CRASH, HANG = b"\x01" * 40, b"\x02" * 40, b"\x03" * 40
HANG_IN_EMIT = b"\x04" * 40
# Reads `analyze @file` or `emit --no-sigs --bytecode @file` and behaves as the first byte of the code says.
ENGINE = """#!/bin/sh
case "$1" in
  analyze) file=$2 ;;
  emit) [ "$2 $3" = "--no-sigs --bytecode" ] || exit 9; file=$4 ;;
  *) exit 9 ;;
esac
code=$(cat "${file#@}")
case "$code" in
  0x01*) i=0; while [ $i -lt SPIN ]; do i=$((i+1)); done ;;
  0x02*) kill -SEGV $$ ;;
  0x03*) exec sleep 60 ;;
  0x04*) [ "$1" = analyze ] || exec sleep 60 ;;
esac
"""


def engine(tmp_path, name="engine", spin=200_000):
    path = tmp_path / name
    path.write_text(ENGINE.replace("SPIN", str(spin)))
    path.chmod(0o755)
    return path


def code_file(tmp_path, code):
    path = tmp_path / "code.hex"
    path.write_text("0x" + code.hex())
    return path


def catalog(tmp_path, codes, split="dev"):
    db = tmp_path / f"{split}.db"
    mark_split(db, split)
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE bytecodes (codehash TEXT, raw_len INTEGER, bytecode_zstd BLOB)")
    for n, code in enumerate(codes):
        blob = zstandard.ZstdCompressor().compress(code)
        conn.execute("INSERT INTO bytecodes VALUES (?, ?, ?)", (f"0x{n:064x}", len(code), blob))
    conn.commit()
    conn.close()
    return db


def test_only_the_work_of_the_process_counts(tmp_path):
    path = engine(tmp_path)
    slow = measure(path, code_file(tmp_path, SLOW))
    fast = measure(path, code_file(tmp_path, b"\x00"))
    assert slow.failure is fast.failure is None
    assert slow.cpu_ms > fast.cpu_ms + 20
    assert fast.peak_mb > 0


def test_waiting_is_not_cpu_time_and_is_cut_off(tmp_path):
    cost = measure(engine(tmp_path), code_file(tmp_path, HANG), timeout=0.5)
    assert cost.failure == "timeout"
    assert cost.cpu_ms < 400


def test_a_signal_is_a_crash(tmp_path):
    assert measure(engine(tmp_path), code_file(tmp_path, CRASH)).failure == "crash"


def test_summary_keeps_outliers_visible_except_on_a_holdout():
    costs = [Cost(1.0, 10.0)] * 98 + [Cost(500.0, 90.0), Cost(900.0, 10.0, "timeout")]
    summary = summarize_costs(costs, blind=False)
    assert summary["cpu_ms"] == {"p50": 1.0, "p90": 1.0, "p99": 900.0, "max": 900.0}
    assert summary["max_peak_mb"] == 90.0
    assert (summary["crashes"], summary["timeouts"], summary["cpu_s"]) == (0, 1, 1.5)
    assert summary["over_1s"] == 0
    blind = summarize_costs([*costs, Cost(1000.1, 9.0), Cost(1000.0, 9.0)], blind=True)
    assert blind["over_1s"] == 1
    assert set(blind["cpu_ms"]) == {"p50", "p90"}
    assert "max_peak_mb" not in blind


def test_compares_two_engines_and_names_the_slowest_contract(tmp_path, monkeypatch, capsys):
    db = catalog(tmp_path, [b"\x00", SLOW, CRASH])
    monkeypatch.setenv("EVM_ATLAS_BIN", str(engine(tmp_path)))
    baseline = engine(tmp_path, "baseline", spin=20_000)
    assert cli.main(["cost-eval", "--db", str(db), "--baseline", str(baseline)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["contracts"] == 3
    assert report["cpu_ratio"] > 2
    slowest = report["slowest"][0]
    assert slowest["codehash"].endswith("1") and slowest["bytes"] == len(SLOW)
    assert slowest["engine_cpu_ms"] > slowest["baseline_cpu_ms"]
    crash = {f"0x{2:064x}": "crash"}
    assert report["failures"] == {"engine": crash, "baseline": crash}


def test_a_skeleton_without_an_end_shows_when_emit_is_measured(tmp_path, monkeypatch, capsys):
    db = catalog(tmp_path, [b"\x00", HANG_IN_EMIT])
    monkeypatch.setenv("EVM_ATLAS_BIN", str(engine(tmp_path)))
    for command, failures in (("analyze", {}), ("emit", {f"0x{1:064x}": "timeout"})):
        args = ["cost-eval", "--db", str(db), "--command", command, "--timeout", "2"]
        assert cli.main(args) == 0
        report = json.loads(capsys.readouterr().out)
        assert (report["command"], report["failures"]) == (command, {"engine": failures})


def test_holdout_reports_aggregates_only(tmp_path):
    db = catalog(tmp_path, [b"\x00", SLOW, CRASH], "holdout")
    report = measure_costs(db, engine(tmp_path))
    assert set(report) == {"command", "contracts", "engine", "blind"}
    assert report["engine"]["crashes"] == 1
    assert "0x" not in json.dumps(report)


def test_an_engine_that_cannot_run_is_an_error(tmp_path):
    broken = tmp_path / "broken"
    broken.write_text("#!/bin/sh\nexit 1\n")
    broken.chmod(0o755)
    with pytest.raises(ValueError, match="cannot analyze"):
        measure_costs(catalog(tmp_path, [b"\x00"]), broken)
    with pytest.raises(FileNotFoundError):
        measure_costs(tmp_path / "missing.db", engine(tmp_path))
