"""Offline tests for `evm_atlas.engine` against `fake_engine.py` (no Rust build needed)."""

import dataclasses
import json
import stat
import sys
import time
from pathlib import Path

import pytest

from evm_atlas.engine import (
    Engine,
    EngineContractMismatch,
    EngineFatalError,
    EngineItemErrors,
    EngineNotFound,
    EngineProtocolError,
    EngineTimeout,
    EngineUsageError,
    resolve_binary,
)

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="uses a POSIX shell wrapper")

FAKE = Path(__file__).with_name("fake_engine.py")
BYTECODE = "0x366004106026575f3560e01c806318160ddd146019576026565b34156022575f5ffd5b5f54005b5f5ffd"


def make_bin(path: Path) -> Path:
    """Write an executable `evm-atlas` at `path` that execs the fake engine."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE}" "$@"\n')
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


@pytest.fixture
def fake(tmp_path, monkeypatch):
    log = tmp_path / "calls.ndjson"
    monkeypatch.setenv("FAKE_ENGINE_LOG", str(log))
    monkeypatch.delenv("FAKE_ENGINE_SCENARIO", raising=False)

    def build(scenario="ok"):
        monkeypatch.setenv("FAKE_ENGINE_SCENARIO", scenario)
        return Engine(make_bin(tmp_path / "bin" / "evm-atlas"), timeout=20)

    build.calls = lambda: [json.loads(x) for x in log.read_text().splitlines()]
    return build


# --- binary resolution -------------------------------------------------------------------------


def test_resolution_prefers_env_over_path_and_target(tmp_path):
    env_bin = make_bin(tmp_path / "env" / "evm-atlas")
    path_dir = make_bin(tmp_path / "onpath" / "evm-atlas").parent
    make_bin(tmp_path / "repo" / "target" / "release" / "evm-atlas")
    env = {"EVM_ATLAS_BIN": str(env_bin), "PATH": str(path_dir)}
    assert resolve_binary(env=env, repo_root=tmp_path / "repo") == env_bin


def test_resolution_prefers_path_over_target(tmp_path):
    path_bin = make_bin(tmp_path / "onpath" / "evm-atlas")
    make_bin(tmp_path / "repo" / "target" / "release" / "evm-atlas")
    got = resolve_binary(env={"PATH": str(path_bin.parent)}, repo_root=tmp_path / "repo")
    assert got == path_bin


def test_resolution_prefers_release_then_debug(tmp_path):
    repo = tmp_path / "repo"
    env = {"PATH": str(tmp_path / "empty")}
    debug = make_bin(repo / "target" / "debug" / "evm-atlas")
    assert resolve_binary(env=env, repo_root=repo) == debug
    release = make_bin(repo / "target" / "release" / "evm-atlas")
    assert resolve_binary(env=env, repo_root=repo) == release


def test_resolution_not_found_has_build_hint(tmp_path):
    with pytest.raises(EngineNotFound, match="cargo build"):
        resolve_binary(env={"PATH": str(tmp_path)}, repo_root=tmp_path)


def test_resolution_env_pointing_nowhere_does_not_fall_back(tmp_path):
    make_bin(tmp_path / "repo" / "target" / "debug" / "evm-atlas")
    env = {"EVM_ATLAS_BIN": str(tmp_path / "missing"), "PATH": ""}
    with pytest.raises(EngineNotFound, match="EVM_ATLAS_BIN"):
        resolve_binary(env=env, repo_root=tmp_path / "repo")


# --- handshake ---------------------------------------------------------------------------------


def test_handshake_succeeds_once_per_engine(fake):
    eng = fake()
    v = eng.version()
    assert (v.contract, v.contract_version, v.engine_version) == ("evm-atlas.cli", 1, "0.0.0-fake")
    assert v.extra == {"analysis_version": 7}
    eng.analyze(BYTECODE)
    eng.analyze(BYTECODE)
    commands = [argv[2] for argv in fake.calls()]
    assert commands == ["version", "analyze", "analyze"]
    assert fake.calls()[0] == ["--contract-version", "1", "version", "--format", "ndjson"]


def test_handshake_mismatch_blocks_analyze(fake):
    eng = fake("mismatch")
    with pytest.raises(EngineContractMismatch, match="v2"):
        eng.analyze(BYTECODE)
    assert [argv[2] for argv in fake.calls()] == ["version"]


# --- analyze parsing ---------------------------------------------------------------------------


def test_analyze_parses_records_and_keeps_unknown_fields(fake):
    res = fake().analyze([BYTECODE, "0x6000"], include=["skeleton", "disasm"])
    assert fake.calls()[-1] == [
        "--contract-version",
        "1",
        "analyze",
        "--format",
        "ndjson",
        "--input",
        "-",
        "--include",
        "skeleton,disasm",
    ]
    assert res.ok and res.exit_code == 0 and res.errors == ()
    assert res.header["command"] == "analyze"
    assert res.summary == {"type": "summary", "items": 2, "ok": 2, "errors": 0, "exit_code": 0}
    assert [c.extra["index"] for c in res.contracts] == [0, 1]
    c = res.contracts[1]
    assert c.codehash.startswith("0x") and len(c.codehash) == 66
    assert c.extra == {
        "index": 1,
        "raw_len": 2,
        "exec_len": 2,
        "instruction_count": 2,
        "block_count": 1,
        "has_fallback_or_receive": False,
        "proxy": {"kind": "none", "static_target": None},
        "metadata": None,
    }
    assert [(f.selector, f.mutability) for f in c.functions] == [
        ("0x18160ddd", "view"),
        ("0xa9059cbb", "nonpayable"),
    ]
    assert c.functions[1].extra == {"entry_pc": 40}
    assert c.events[0].topic0 == "0x" + "dd" * 32
    assert c.events[0].extra == {"log_arity": 3, "pc": 77}
    with pytest.raises(dataclasses.FrozenInstanceError):
        c.codehash = "0x00"


# --- exit codes --------------------------------------------------------------------------------


def test_item_errors_non_strict_returns_partial_result(fake):
    res = fake().analyze([BYTECODE, "0xzz", "0x00"])
    assert res.exit_code == 3 and not res.ok
    assert [c.extra["index"] for c in res.contracts] == [0, 2]
    assert len(res.errors) == 1
    err = res.errors[0]
    assert (err.index, err.code, err.message) == (1, "invalid_hex", "bad hex at 1")


def test_blank_bytecode_is_rejected_before_it_shifts_indexes(fake):
    eng = fake()
    for bad in ([BYTECODE, "  ", "0x00"], ["0x00\n0x01"]):
        with pytest.raises(ValueError, match="non-empty single-line"):
            eng.analyze(bad)
    assert not any("analyze" in argv for argv in fake.calls())


def test_item_errors_strict_raises_with_result(fake):
    with pytest.raises(EngineItemErrors) as exc:
        fake().analyze([BYTECODE, "nothex"], strict=True)
    assert exc.value.exit_code == 3
    assert [e.code for e in exc.value.result.errors] == ["invalid_hex"]
    assert len(exc.value.result.contracts) == 1


def test_strict_passes_clean_runs(fake):
    assert fake().analyze(BYTECODE, strict=True).ok


def test_exit_2_is_usage_error_from_stderr(fake):
    with pytest.raises(EngineUsageError, match="unexpected argument") as exc:
        fake("usage").analyze(BYTECODE)
    assert exc.value.exit_code == 2
    assert "--bogus" in exc.value.stderr


def test_exit_4_parses_fatal_error_record(fake):
    with pytest.raises(EngineContractMismatch, match="engine speaks 2") as exc:
        fake("refuse").analyze(BYTECODE)
    assert (exc.value.exit_code, exc.value.code) == (4, "unsupported_contract_version")


def test_exit_1_with_garbage_stdout_is_fatal(fake):
    with pytest.raises(EngineFatalError, match="disk full") as exc:
        fake("fatal").analyze(BYTECODE)
    assert exc.value.exit_code == 1


def test_unicode_line_separators_stay_inside_one_record(fake):
    res = fake("unicode").analyze([BYTECODE, "0x00"])
    assert len(res.contracts) == 2
    assert res.contracts[1].extra["skeleton"] == "line\u2028sep\u2029para\u0085next \u00e9"


def test_record_missing_required_field_is_protocol_error(fake):
    with pytest.raises(EngineProtocolError, match="selector") as exc:
        fake("missing_field").analyze(BYTECODE)
    assert (exc.value.code, exc.value.exit_code) == ("invalid_record", 0)


def test_missing_summary_is_truncated_even_on_exit_0(fake):
    with pytest.raises(EngineProtocolError) as exc:
        fake("truncated").analyze(BYTECODE)
    assert (exc.value.code, exc.value.exit_code) == ("truncated_stream", 0)


def test_timeout_kills_engine(fake):
    eng = fake("sleep")
    eng.version()
    start = time.monotonic()
    with pytest.raises(EngineTimeout) as exc:
        eng.analyze(BYTECODE, timeout=0.5)
    assert exc.value.code == "timeout"
    assert time.monotonic() - start < 10


def test_default_engine_uses_resolution(tmp_path, monkeypatch):
    bin_path = make_bin(tmp_path / "evm-atlas")
    monkeypatch.setenv("EVM_ATLAS_BIN", str(bin_path))
    assert Engine().binary == bin_path
