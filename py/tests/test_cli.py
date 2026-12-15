"""Offline unit tests for the `evm-atlas-py` CLI."""

from __future__ import annotations

import json
import subprocess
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
        "mutability": {"exact": 2, "checked": 3, "accuracy": 0.6667},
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
        (["llm-lift", "--limit", "0"], "--limit"),
        (["llm-lift", "--concurrency", "0"], "--concurrency"),
        (["llm-lift", "--concurrency", "64"], "--concurrency"),
        (["llm-diagnose", "--max-cases", "0"], "--max-cases"),
    ],
)
def test_argument_validation_errors(argv, fragment, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert fragment in err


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
        "  Mutability: acc=0.6667 (2/3)",
        "",
        "  [Bad | 0.8.19 | 0xabcdef012345] tp=2/4",
        "    missed (2): 0xaaaaaaaa (foo()), 0xbbbbbbbb (bar())",
        "    extra  (1): 0xcccccccc",
    ]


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
    assert json.loads(capsys.readouterr().out) == report
    assert captured["db_path"] == Path("eval.db")


# --- llm-status -------------------------------------------------------------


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
