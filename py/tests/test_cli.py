"""Offline unit tests for the `evm-atlas-py` CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

import evm_atlas.cli as cli


class FakeRpc:
    instances: list[FakeRpc] = []
    chain_id_value = 1
    block_number_value = 123
    blocks: dict[int, list[dict]] = {}

    def __init__(self, url: str | None = None, timeout: float = 60.0) -> None:
        self.url = url or "http://127.0.0.1:8545"
        self.timeout = timeout
        self.closed = False
        FakeRpc.instances.append(self)

    def __enter__(self) -> FakeRpc:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self.closed = True

    def chain_id(self) -> int:
        return FakeRpc.chain_id_value

    def block_number(self) -> int:
        return FakeRpc.block_number_value

    def scan_block_creations(self, block_number: int) -> list[dict]:
        return list(FakeRpc.blocks.get(block_number, []))


@pytest.fixture(autouse=True)
def _reset_fake_rpc(monkeypatch):
    FakeRpc.instances = []
    FakeRpc.chain_id_value = 1
    FakeRpc.block_number_value = 123
    FakeRpc.blocks = {}
    monkeypatch.setattr(cli, "ArchiveRpcClient", FakeRpc)


def make_eval_report() -> dict:
    return {
        "contracts_evaluated": 2,
        "selectors": {
            "tp": 3,
            "pred": 4,
            "gt": 5,
            "precision": 0.75,
            "recall": 0.6,
            "f1": 0.6667,
        },
        "events": {
            "tp": 1,
            "pred": 1,
            "gt": 2,
            "precision": 1.0,
            "recall": 0.5,
            "f1": 0.6667,
        },
        "errors": {
            "tp": 1,
            "pred": 2,
            "gt": 4,
            "precision": 0.5,
            "recall": 0.25,
            "f1": 0.3333,
            "attainable": 2,
            "attainable_recall": 0.5,
        },
        "mutability": {"exact": 2, "checked": 3, "accuracy": 0.6667},
        "fallback": {"tp": 1, "pred": 2, "gt": 1, "precision": 0.5, "recall": 1.0, "f1": 0.6667},
        "compiler": {"tp": 1, "pred": 2, "gt": 4, "precision": 0.5, "recall": 0.25, "f1": 0.3333},
        "version": {"tp": 1, "pred": 1, "gt": 3, "precision": 1.0, "recall": 0.3333, "f1": 0.5},
        "per_contract": [
            {
                "codehash": "0x1111111111111111111111111111111111111111111111111111111111111111",
                "contract_name": "Good",
                "compiler_version": "0.8.20",
                "gt_selectors": 1,
                "pred_selectors": 1,
                "tp_selectors": 1,
                "missed_selectors": [],
                "extra_selectors": [],
            },
            {
                "codehash": "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "contract_name": "Bad",
                "compiler_version": "0.8.19",
                "gt_selectors": 4,
                "pred_selectors": 3,
                "tp_selectors": 2,
                "missed_selectors": ["0xaaaaaaaa (foo())", "0xbbbbbbbb (bar())"],
                "extra_selectors": ["0xcccccccc"],
            },
        ],
    }


# --- build_parser -----------------------------------------------------------


def test_parser_all_subcommands_defaults():
    parser = cli.build_parser()

    args = parser.parse_args(["rpc-check"])
    assert args.cmd == "rpc-check"
    assert args.rpc is None
    assert args.json is False

    args = parser.parse_args(["bootstrap-sourcify", "--addresses", "0xabc"])
    assert args.cmd == "bootstrap-sourcify"
    assert args.db == Path("../data/atlas.db")
    assert args.rpc is None
    assert args.no_rpc is False
    assert args.addresses == ["0xabc"]

    args = parser.parse_args(["sync-blocks", "--from-block", "10", "--to-block", "20"])
    assert args.cmd == "sync-blocks"
    assert args.from_block == 10
    assert args.to_block == 20
    assert args.db == Path("../data/atlas.db")
    assert args.rpc is None
    assert args.json is False

    args = parser.parse_args(["eval"])
    assert args.cmd == "eval"
    assert args.db == Path("../data/atlas.db")
    assert args.json is False

    args = parser.parse_args(["llm-status"])
    assert args.cmd == "llm-status"
    assert args.provider is None
    assert args.llm_url is None
    assert args.model is None

    args = parser.parse_args(["llm-lift"])
    assert args.cmd == "llm-lift"
    assert args.db == Path("../data/atlas.db")
    assert args.codehashes is None
    assert args.limit == 8
    assert args.concurrency == 4
    assert args.effort == "low"
    assert args.provider is None
    assert args.llm_url is None
    assert args.model is None
    assert args.api_key is None
    assert args.json is False

    args = parser.parse_args(["llm-diagnose"])
    assert args.cmd == "llm-diagnose"
    assert args.db == Path("../data/atlas.db")
    assert args.max_cases == 3
    assert args.effort == "high"
    assert args.provider is None
    assert args.llm_url is None
    assert args.model is None
    assert args.api_key is None
    assert args.json is False


def test_parser_all_subcommands_explicit_flags():
    parser = cli.build_parser()

    args = parser.parse_args(["rpc-check", "--rpc", "http://example", "--json"])
    assert args.rpc == "http://example"
    assert args.json is True

    args = parser.parse_args(
        [
            "bootstrap-sourcify",
            "--db",
            "custom.db",
            "--rpc",
            "http://rpc",
            "--no-rpc",
            "--addresses",
            "0x1",
            "0x2",
        ]
    )
    assert args.db == Path("custom.db")
    assert args.rpc == "http://rpc"
    assert args.no_rpc is True
    assert args.addresses == ["0x1", "0x2"]

    args = parser.parse_args(
        [
            "sync-blocks",
            "--from-block",
            "1",
            "--to-block",
            "2",
            "--db",
            "sync.db",
            "--rpc",
            "http://rpc",
            "--json",
        ]
    )
    assert args.from_block == 1
    assert args.to_block == 2
    assert args.db == Path("sync.db")
    assert args.rpc == "http://rpc"
    assert args.json is True

    args = parser.parse_args(["eval", "--db", "eval.db", "--json"])
    assert args.db == Path("eval.db")
    assert args.json is True

    args = parser.parse_args(
        ["llm-status", "--provider", "anthropic", "--llm-url", "http://llm", "--model", "m"]
    )
    assert args.provider == "anthropic"
    assert args.llm_url == "http://llm"
    assert args.model == "m"

    args = parser.parse_args(
        [
            "llm-lift",
            "--db",
            "lift.db",
            "--codehashes",
            "0xaa",
            "0xbb",
            "--limit",
            "3",
            "--concurrency",
            "2",
            "--effort",
            "max",
            "--provider",
            "gemini",
            "--llm-url",
            "http://llm",
            "--model",
            "gemini-pro",
            "--api-key",
            "test-key",
            "--json",
        ]
    )
    assert args.db == Path("lift.db")
    assert args.codehashes == ["0xaa", "0xbb"]
    assert args.limit == 3
    assert args.concurrency == 2
    assert args.effort == "max"
    assert args.provider == "gemini"
    assert args.llm_url == "http://llm"
    assert args.model == "gemini-pro"
    assert args.api_key == "test-key"
    assert args.json is True

    args = parser.parse_args(
        [
            "llm-diagnose",
            "--db",
            "diag.db",
            "--max-cases",
            "5",
            "--effort",
            "none",
            "--provider",
            "openai",
            "--llm-url",
            "http://llm",
            "--model",
            "gpt",
            "--api-key",
            "test-key",
            "--json",
        ]
    )
    assert args.db == Path("diag.db")
    assert args.max_cases == 5
    assert args.effort == "none"
    assert args.provider == "openai"
    assert args.llm_url == "http://llm"
    assert args.model == "gpt"
    assert args.api_key == "test-key"
    assert args.json is True


# --- argument validation ----------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "fragment"),
    [
        (["sync-blocks", "--from-block", "10", "--to-block", "5"], "--from-block"),
        (["sync-blocks", "--from-block", "-1", "--to-block", "5"], "non-negative"),
        (["sync-blocks", "--from-block", "0", "--to-block", "-1"], "non-negative"),
        (["sync-blocks", "--from-block", "0", "--to-block", str(cli.MAX_BLOCK_RANGE)], "maximum"),
        (["llm-lift", "--limit", "0"], "--limit"),
        (["llm-lift", "--limit", "-1"], "--limit"),
        (["llm-lift", "--concurrency", "0"], "--concurrency"),
        (["llm-lift", "--concurrency", "-1"], "--concurrency"),
        (["llm-lift", "--concurrency", "33"], "--concurrency"),
        (["llm-lift", "--concurrency", "64"], "--concurrency"),
        (["llm-diagnose", "--max-cases", "0"], "--max-cases"),
        (["llm-diagnose", "--max-cases", "-1"], "--max-cases"),
    ],
)
def test_argument_validation_errors(argv, fragment, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert fragment in err


def test_llm_validation_boundaries_accepted(monkeypatch, capsys):
    async def fake_lift(**kwargs):
        return []

    async def fake_diagnose(**kwargs):
        return []

    monkeypatch.setattr(cli, "batch_lift_contracts", fake_lift)
    monkeypatch.setattr(cli, "diagnose_eval_failures", fake_diagnose)

    assert cli.main(["llm-lift", "--limit", "1", "--concurrency", "32"]) == 0
    assert cli.main(["llm-diagnose", "--max-cases", "1"]) == 0
    capsys.readouterr()


# --- rpc-check --------------------------------------------------------------


def test_rpc_check_text(capsys):
    assert cli.main(["rpc-check"]) == 0
    out = capsys.readouterr().out
    assert out == "Connected to http://127.0.0.1:8545 | chain_id=1 | head_block=123\n"
    assert FakeRpc.instances[0].closed is True


def test_rpc_check_json(capsys):
    assert cli.main(["rpc-check", "--rpc", "http://custom", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data == {"url": "http://custom", "chain_id": 1, "head_block": 123}


# --- bootstrap-sourcify -----------------------------------------------------


def test_bootstrap_sourcify_rpc_flag_inversion_and_multiple_addresses(monkeypatch, capsys):
    result = {"requested": 2, "sourcify_found": 1, "ingested": 1, "skipped": 1}
    captured: list[dict] = []

    def fake_bootstrap(**kwargs):
        captured.append(kwargs)
        return result

    monkeypatch.setattr(cli, "bootstrap_from_sourcify", fake_bootstrap)

    base_argv = [
        "bootstrap-sourcify",
        "--db",
        "custom.db",
        "--rpc",
        "http://rpc",
        "--addresses",
        "0xAbC",
        "0xdef",
    ]
    assert cli.main(base_argv) == 0
    first_out = capsys.readouterr().out
    assert json.loads(first_out) == result
    assert captured[-1] == {
        "addresses": ["0xAbC", "0xdef"],
        "db_path": Path("custom.db"),
        "rpc_url": "http://rpc",
        "use_rpc_fallback": True,
    }

    assert cli.main([*base_argv, "--no-rpc"]) == 0
    second_out = capsys.readouterr().out
    assert second_out == first_out
    assert captured[-1]["use_rpc_fallback"] is False


def test_bootstrap_sourcify(monkeypatch, capsys):
    captured = {}

    def fake_bootstrap(**kwargs):
        captured.update(kwargs)
        return {"requested": 1, "sourcify_found": 1, "ingested": 1, "skipped": 0}

    monkeypatch.setattr(cli, "bootstrap_from_sourcify", fake_bootstrap)

    assert cli.main(["bootstrap-sourcify", "--addresses", "0xabc", "--no-rpc"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out) == {
        "requested": 1,
        "sourcify_found": 1,
        "ingested": 1,
        "skipped": 0,
    }
    assert captured == {
        "addresses": ["0xabc"],
        "db_path": Path("../data/atlas.db"),
        "rpc_url": None,
        "use_rpc_fallback": False,
    }


# --- sync-blocks ------------------------------------------------------------


def test_sync_blocks_empty_range_skips_shell_out(monkeypatch, capsys):
    def fail_find_rust_cli():
        raise AssertionError("find_rust_cli must not be called when no contracts are found")

    def fail_run(*args, **kwargs):
        raise AssertionError("subprocess.run must not be called when no contracts are found")

    monkeypatch.setattr(cli, "find_rust_cli", fail_find_rust_cli)
    monkeypatch.setattr(cli.subprocess, "run", fail_run)

    assert cli.main(["sync-blocks", "--from-block", "10", "--to-block", "10"]) == 0
    assert capsys.readouterr().out == "No top-level deployments found in range.\n"
    assert FakeRpc.instances[0].closed is True


def test_sync_blocks_zero_single_block_is_valid(monkeypatch, capsys):
    assert cli.main(["sync-blocks", "--from-block", "0", "--to-block", "0"]) == 0
    assert capsys.readouterr().out == "No top-level deployments found in range.\n"


def test_sync_blocks_empty_range_json(monkeypatch, capsys):
    monkeypatch.setattr(
        cli,
        "find_rust_cli",
        lambda: (_ for _ in ()).throw(AssertionError("find_rust_cli must not be called")),
    )

    assert cli.main(["sync-blocks", "--from-block", "10", "--to-block", "10", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data == {
        "from_block": 10,
        "to_block": 10,
        "contracts_found": 0,
        "contracts": [],
    }


def test_sync_blocks_text_and_temp_cleanup(monkeypatch, capsys):
    row = {"address": "0xabc", "bytecode": "0x6000", "block_number": 10}
    FakeRpc.blocks = {10: [row]}
    captured: dict = {}

    def fake_run(cmd, check=False):
        captured["cmd"] = cmd
        tmp_path = Path(cmd[2])
        captured["path"] = tmp_path
        captured["content"] = tmp_path.read_text()
        assert tmp_path.exists()
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(cli, "find_rust_cli", lambda: Path("evm-atlas-fake"))
    monkeypatch.setattr(cli.subprocess, "run", fake_run)

    assert cli.main(["sync-blocks", "--from-block", "10", "--to-block", "11"]) == 0
    assert capsys.readouterr().out == "block 10: found 1 new contract(s)\n"
    assert Path(captured["cmd"][0]) == Path("evm-atlas-fake")
    assert captured["cmd"][1:] == [
        "ingest-jsonl",
        str(captured["path"]),
        "--db",
        "../data/atlas.db",
        "--source",
        "rpc_sync",
    ]
    assert [json.loads(line) for line in captured["content"].splitlines()] == [row]
    assert not captured["path"].exists()
    assert FakeRpc.instances[0].closed is True


def test_sync_blocks_json_and_temp_cleanup(monkeypatch, capsys):
    row = {"address": "0xabc", "bytecode": "0x6000", "block_number": 10}
    FakeRpc.blocks = {10: [row]}
    captured: dict = {}

    def fake_run(cmd, check=False):
        captured["path"] = Path(cmd[2])
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(cli, "find_rust_cli", lambda: Path("evm-atlas-fake"))
    monkeypatch.setattr(cli.subprocess, "run", fake_run)

    assert cli.main(["sync-blocks", "--from-block", "10", "--to-block", "10", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data == {
        "from_block": 10,
        "to_block": 10,
        "contracts_found": 1,
        "contracts": [row],
    }
    assert not captured["path"].exists()


def test_sync_blocks_cleans_temp_on_subprocess_error(monkeypatch):
    row = {"address": "0xabc", "bytecode": "0x6000", "block_number": 10}
    FakeRpc.blocks = {10: [row]}
    captured: dict = {}

    def failing_run(cmd, check=False):
        captured["path"] = Path(cmd[2])
        assert captured["path"].exists()
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(cli, "find_rust_cli", lambda: Path("evm-atlas-fake"))
    monkeypatch.setattr(cli.subprocess, "run", failing_run)

    with pytest.raises(subprocess.CalledProcessError):
        cli.main(["sync-blocks", "--from-block", "10", "--to-block", "10"])
    assert not captured["path"].exists()


# --- eval -------------------------------------------------------------------


def test_format_eval_summary():
    report = make_eval_report()
    text = cli.format_eval_summary(report)
    assert text.splitlines() == [
        "Evaluated 2 verified unique bytecodes:",
        "  Selectors : P=0.7500  R=0.6000  F1=0.6667 (tp=3 pred=4 gt=5)",
        "  Events    : P=1.0000  R=0.5000  F1=0.6667 (tp=1 pred=1 gt=2)",
        "  Errors    : P=0.5000  R=0.2500  F1=0.3333 (tp=1 pred=2 gt=4)  attainable R=0.5000 of 2",
        "  Mutability: acc=0.6667 (2/3)",
        "  Fallback  : P=0.5000  R=1.0000  F1=0.6667 (tp=1 pred=2 gt=1)",
        "  Compiler  : P=0.5000  R=0.2500 (right=1 named=2 of 4), version right=1 named=1 of 3",
        "",
        "  [Bad | 0.8.19 | 0xabcdef012345] tp=2/4",
        "    missed (2): 0xaaaaaaaa (foo()), 0xbbbbbbbb (bar())",
        "    extra  (1): 0xcccccccc",
    ]


def test_format_eval_summary_empty_db():
    report = {
        "contracts_evaluated": 0,
        "selectors": {
            "tp": 0,
            "pred": 0,
            "gt": 0,
            "precision": 1.0,
            "recall": 1.0,
            "f1": 1.0,
        },
        "events": {
            "tp": 0,
            "pred": 0,
            "gt": 0,
            "precision": 1.0,
            "recall": 1.0,
            "f1": 1.0,
        },
        "errors": {
            "tp": 0,
            "pred": 0,
            "gt": 0,
            "precision": 1.0,
            "recall": 1.0,
            "f1": 1.0,
        },
        "mutability": {"exact": 0, "checked": 0, "accuracy": 0.0},
        "fallback": {"tp": 0, "pred": 0, "gt": 0, "precision": 0.0, "recall": 0.0, "f1": 0.0},
        "per_contract": [],
    }
    assert cli.format_eval_summary(report).splitlines() == [
        "Evaluated 0 verified unique bytecodes:",
        "  Selectors : P=1.0000  R=1.0000  F1=1.0000 (tp=0 pred=0 gt=0)",
        "  Events    : P=1.0000  R=1.0000  F1=1.0000 (tp=0 pred=0 gt=0)",
        "  Errors    : P=1.0000  R=1.0000  F1=1.0000 (tp=0 pred=0 gt=0)",
        "  Mutability: acc=0.0000 (0/0)",
        "  Fallback  : P=0.0000  R=0.0000  F1=0.0000 (tp=0 pred=0 gt=0)",
    ]


def test_format_eval_summary_truncates_long_selector_lists():
    report = make_eval_report()
    missed = [f"0x{i:08x} (f{i}())" for i in range(8)]
    extra = [f"0x{i:08x}" for i in range(7)]
    report["per_contract"][1]["missed_selectors"] = missed
    report["per_contract"][1]["extra_selectors"] = extra
    lines = cli.format_eval_summary(report).splitlines()
    assert "    missed (8): " + ", ".join(missed[:6]) + ", ... (+2 more)" in lines
    assert "    extra  (7): " + ", ".join(extra[:6]) + ", ... (+1 more)" in lines


def test_eval_text(monkeypatch, capsys):
    report = make_eval_report()
    captured = {}

    def fake_evaluate(db_path):
        captured["db_path"] = db_path
        return report

    monkeypatch.setattr(cli, "evaluate_store", fake_evaluate)

    assert cli.main(["eval"]) == 0
    assert capsys.readouterr().out == cli.format_eval_summary(report) + "\n"
    assert captured["db_path"] == Path("../data/atlas.db")


def test_eval_json(monkeypatch, capsys):
    report = make_eval_report()
    captured = {}

    def fake_evaluate(db_path):
        captured["db_path"] = db_path
        return report

    monkeypatch.setattr(cli, "evaluate_store", fake_evaluate)

    assert cli.main(["eval", "--db", "eval.db", "--json"]) == 0
    out = capsys.readouterr().out
    assert out == json.dumps(report, indent=2) + "\n"
    assert json.loads(out) == report
    assert captured["db_path"] == Path("eval.db")


# --- llm-status -------------------------------------------------------------


def test_main_without_argv_uses_sys_argv(monkeypatch, capsys):
    status = {"provider": "openai", "api_key_configured": True}
    captured = {}

    def fake_status(**kwargs):
        captured.update(kwargs)
        return status

    monkeypatch.setattr(cli, "check_llm_status", fake_status)
    monkeypatch.setattr(sys, "argv", ["evm-atlas-py", "llm-status", "--provider", "openai"])

    assert cli.main() == 0
    assert json.loads(capsys.readouterr().out) == status
    assert captured == {"provider": "openai", "base_url": None, "model": None}


def test_llm_status(monkeypatch, capsys):
    status = {
        "provider": "anthropic",
        "llm_base_url": "http://llm",
        "default_model": "m",
        "api_key_configured": False,
        "llm_reachable": False,
        "cpu_cores": 4,
    }
    captured = {}

    def fake_status(**kwargs):
        captured.update(kwargs)
        return status

    monkeypatch.setattr(cli, "check_llm_status", fake_status)

    assert (
        cli.main(
            ["llm-status", "--provider", "anthropic", "--llm-url", "http://llm", "--model", "m"]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out) == status
    assert captured == {"provider": "anthropic", "base_url": "http://llm", "model": "m"}


# --- llm-lift ---------------------------------------------------------------


def make_lift_rows() -> list[dict]:
    return [
        {
            "codehash": "0x" + "ab" * 32,
            "elapsed_ms": 42,
            "prompt_tokens": 100,
            "cached_tokens": 20,
            "completion_tokens": 50,
        }
    ]


def test_llm_lift_text(monkeypatch, capsys):
    rows = make_lift_rows()
    captured = {}

    async def fake_lift(**kwargs):
        captured.update(kwargs)
        return rows

    monkeypatch.setattr(cli, "batch_lift_contracts", fake_lift)

    assert (
        cli.main(
            [
                "llm-lift",
                "--db",
                "lift.db",
                "--codehashes",
                "0xaa",
                "--limit",
                "3",
                "--concurrency",
                "2",
                "--effort",
                "max",
                "--provider",
                "openai",
                "--llm-url",
                "http://llm",
                "--model",
                "gpt",
                "--api-key",
                "test-key",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert out == (
        "Lifted 1 contract(s):\n  0xabababababab | 42ms | ptok=100 (cached=20) ctok=50\n"
    )
    assert captured == {
        "db_path": Path("lift.db"),
        "codehashes": ["0xaa"],
        "limit": 3,
        "concurrency": 2,
        "reasoning_effort": "max",
        "provider": "openai",
        "base_url": "http://llm",
        "model": "gpt",
        "api_key": "test-key",
    }


def test_llm_lift_json(monkeypatch, capsys):
    rows = make_lift_rows()

    async def fake_lift(**kwargs):
        return rows

    monkeypatch.setattr(cli, "batch_lift_contracts", fake_lift)

    assert cli.main(["llm-lift", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == rows


@pytest.mark.parametrize(
    ("extra_argv", "expected"),
    [
        ([], None),
        (["--codehashes"], []),
        (["--codehashes", "0xaa", "0xbb"], ["0xaa", "0xbb"]),
    ],
)
def test_llm_lift_codehashes_passthrough(monkeypatch, capsys, extra_argv, expected):
    captured = {}

    async def fake_lift(**kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr(cli, "batch_lift_contracts", fake_lift)

    assert cli.main(["llm-lift", *extra_argv]) == 0
    capsys.readouterr()
    assert captured["codehashes"] == expected


@pytest.mark.parametrize("mode", [[], ["--json"]])
def test_llm_lift_never_prints_api_key(monkeypatch, capsys, mode):
    secret = "super-secret-api-key"

    async def fake_lift(**kwargs):
        assert kwargs["api_key"] == secret
        return make_lift_rows()

    monkeypatch.setattr(cli, "batch_lift_contracts", fake_lift)

    assert cli.main(["llm-lift", "--api-key", secret, *mode]) == 0
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err


# --- llm-diagnose -----------------------------------------------------------


def test_llm_diagnose_no_failures(monkeypatch, capsys):
    captured = {}

    async def fake_diagnose(**kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr(cli, "diagnose_eval_failures", fake_diagnose)

    assert (
        cli.main(
            [
                "llm-diagnose",
                "--db",
                "diag.db",
                "--max-cases",
                "5",
                "--effort",
                "none",
                "--provider",
                "anthropic",
                "--llm-url",
                "http://llm",
                "--model",
                "m",
                "--api-key",
                "test-key",
            ]
        )
        == 0
    )
    assert capsys.readouterr().out == "No failing contracts to diagnose!\n"
    assert captured == {
        "db_path": Path("diag.db"),
        "max_cases": 5,
        "reasoning_effort": "none",
        "provider": "anthropic",
        "base_url": "http://llm",
        "model": "m",
        "api_key": "test-key",
    }


def test_llm_diagnose_no_failures_json(monkeypatch, capsys):
    async def fake_diagnose(**kwargs):
        return []

    monkeypatch.setattr(cli, "diagnose_eval_failures", fake_diagnose)

    assert cli.main(["llm-diagnose", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []


def test_llm_diagnose_with_failures(monkeypatch, capsys):
    rows = [
        {
            "contract_name": "Foo",
            "codehash": "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "elapsed_ms": 123,
            "content": "Diagnosis body",
        }
    ]

    async def fake_diagnose(**kwargs):
        return rows

    monkeypatch.setattr(cli, "diagnose_eval_failures", fake_diagnose)

    assert cli.main(["llm-diagnose"]) == 0
    assert capsys.readouterr().out == (
        "\n=== Diagnosis: Foo (0xabcdef012345) [123ms] ===\nDiagnosis body\n"
    )


def test_llm_diagnose_with_failures_json(monkeypatch, capsys):
    rows = [
        {
            "contract_name": "Foo",
            "codehash": "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "elapsed_ms": 123,
            "content": "Diagnosis body",
        }
    ]

    async def fake_diagnose(**kwargs):
        return rows

    monkeypatch.setattr(cli, "diagnose_eval_failures", fake_diagnose)

    assert cli.main(["llm-diagnose", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == rows


@pytest.mark.parametrize("mode", [[], ["--json"]])
def test_llm_diagnose_never_prints_api_key(monkeypatch, capsys, mode):
    secret = "super-secret-api-key"
    rows = [
        {
            "contract_name": "Foo",
            "codehash": "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "elapsed_ms": 123,
            "content": "Diagnosis body",
        }
    ]

    async def fake_diagnose(**kwargs):
        assert kwargs["api_key"] == secret
        return rows

    monkeypatch.setattr(cli, "diagnose_eval_failures", fake_diagnose)

    assert cli.main(["llm-diagnose", "--api-key", secret, *mode]) == 0
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err


@pytest.mark.parametrize(
    ("command", "flag"),
    [
        (["sample-active", "--db", "x", "--split", "dev"], "--exclude-db"),
        (["sample-created", "--db", "x", "--split", "dev"], "--exclude-db"),
        (["sample-catalog", "--db", "x", "--split", "dev"], "--exclude-db"),
        (["check-split", "--db", "x"], "--against"),
    ],
)
def test_repeated_catalog_flags_add_up(command, flag):
    # Keeping only the last one would silently leave clones of the other catalogs in the split.
    args = cli.build_parser().parse_args([*command, flag, "a", "b", flag, "c"])
    assert getattr(args, flag[2:].replace("-", "_")) == [Path("a"), Path("b"), Path("c")]
