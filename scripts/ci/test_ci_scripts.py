#!/usr/bin/env python3
"""Offline tests for the repository CI gate shell scripts and swarm label setup (stdlib only)."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
CHECK_SCRIPT = SCRIPTS / "check.sh"
CONTRACT_SCRIPT = SCRIPTS / "ci" / "contract.sh"
CORPUS_SCRIPT = SCRIPTS / "ci" / "corpus.sh"
EVAL_GATE_SCRIPT = SCRIPTS / "ci" / "eval-gate.sh"
LABELS_SCRIPT = SCRIPTS / "swarm" / "labels.sh"

CORE_SWARM_LABELS = (
    "swarm:ready",
    "swarm:claimed",
    "swarm:stale",
    "swarm:join",
    "swarm:draft",
    "no-merge",
)


def run_cmd(
    args: list[str], *, cwd: Path, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def init_temp_repo() -> tuple[tempfile.TemporaryDirectory[str], Path]:
    td = tempfile.TemporaryDirectory()
    root = Path(td.name)
    result = run_cmd(["git", "init", "-q", str(root)], cwd=root)
    if result.returncode != 0:
        td.cleanup()
        raise RuntimeError(f"git init failed: {result.stderr}")
    return td, root


def copy_script(script: Path, root: Path) -> Path:
    dest = root / script.relative_to(ROOT)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(script, dest)
    return dest


def write_fake_cli(
    root: Path,
    payload: str,
    *,
    exit_code: int = 0,
    name: str = "fake-evm-atlas",
) -> Path:
    payload_path = root / f"{name}.ndjson"
    payload_path.write_text(payload, encoding="utf-8")
    cli = root / name
    cli.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"cat {shlex.quote(str(payload_path))}\n"
        f"exit {exit_code}\n",
        encoding="utf-8",
    )
    cli.chmod(0o755)
    return cli


def write_fake_broken_pipe_cli(root: Path) -> Path:
    """Fake CLI emitting a valid header then streaming records until head closes the pipe."""
    header = '{"contract":"evm-atlas.cli","version":"0.1.0"}\n'
    cli = root / "fake-evm-atlas-broken-pipe"
    cli.write_text(
        "#!/usr/bin/env python3\n"
        "import os\n"
        "import sys\n"
        f"header = {header!r}.encode()\n"
        'chunk = b\'{"record":"extra"}\\n\' * 1024\n'
        "try:\n"
        "    sys.stdout.buffer.write(header)\n"
        "    sys.stdout.buffer.flush()\n"
        "    for _ in range(1000):\n"
        "        sys.stdout.buffer.write(chunk)\n"
        "        sys.stdout.buffer.flush()\n"
        "except BrokenPipeError:\n"
        "    os._exit(0)\n",
        encoding="utf-8",
    )
    cli.chmod(0o755)
    return cli


def write_fake_cargo(root: Path, *, output: str = "", exit_code: int = 0) -> tuple[Path, Path]:
    bin_dir = root / "bin"
    bin_dir.mkdir(exist_ok=True)
    log = root / "cargo.log"
    output_file = root / "cargo.stdout"
    output_file.write_text(output, encoding="utf-8")
    cargo = bin_dir / "cargo"
    cargo.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"printf '%s\\n' \"$@\" > {shlex.quote(str(log))}\n"
        f"cat {shlex.quote(str(output_file))}\n"
        f"exit {exit_code}\n",
        encoding="utf-8",
    )
    cargo.chmod(0o755)
    return bin_dir, log


def documented_streams() -> set[str]:
    text = (ROOT / "SWARM.md").read_text(encoding="utf-8")
    return set(re.findall(r"^\|\s*`([a-z][a-z0-9-]+)`\s*\|", text, flags=re.MULTILINE))


def run_labels_with_fake_gh(
    args: list[str] | None = None,
) -> tuple[list[list[str]], subprocess.CompletedProcess[str]]:
    td, root = init_temp_repo()
    try:
        fake_bin = root / "bin"
        fake_bin.mkdir()
        log = root / "gh.log"
        fake_gh = fake_bin / "gh"
        fake_gh.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'printf "%s\\n" "$@" >> "$GH_LOG"\n'
            'printf "%s\\n" "--END--" >> "$GH_LOG"\n',
            encoding="utf-8",
        )
        fake_gh.chmod(0o755)
        script = copy_script(LABELS_SCRIPT, root)
        env = os.environ.copy()
        env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"
        env["GH_LOG"] = str(log)
        cli_args = ["example/repo"] if args is None else args
        result = run_cmd(["bash", str(script), *cli_args], cwd=root, env=env)
        invocations: list[list[str]] = []
        if log.exists():
            current: list[str] = []
            for line in log.read_text(encoding="utf-8").splitlines():
                if line == "--END--":
                    invocations.append(current)
                    current = []
                else:
                    current.append(line)
        return invocations, result
    finally:
        td.cleanup()


class ShellSyntaxTests(unittest.TestCase):
    def test_gate_scripts_parse_with_bash(self) -> None:
        for script in (
            CHECK_SCRIPT,
            CONTRACT_SCRIPT,
            CORPUS_SCRIPT,
            EVAL_GATE_SCRIPT,
            LABELS_SCRIPT,
        ):
            with self.subTest(script=str(script.relative_to(ROOT))):
                self.assertTrue(script.is_file())
                result = run_cmd(["bash", "-n", str(script)], cwd=ROOT)
                self.assertEqual(result.returncode, 0, msg=result.stderr)

    def test_gate_scripts_enable_strict_mode(self) -> None:
        for script in (
            CHECK_SCRIPT,
            CONTRACT_SCRIPT,
            CORPUS_SCRIPT,
            EVAL_GATE_SCRIPT,
            LABELS_SCRIPT,
        ):
            with self.subTest(script=str(script.relative_to(ROOT))):
                text = script.read_text(encoding="utf-8")
                self.assertIn("set -euo pipefail", text)

    def test_check_script_invokes_all_offline_gates(self) -> None:
        text = CHECK_SCRIPT.read_text(encoding="utf-8")
        active_lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.assertIn('cd "$(git rev-parse --show-toplevel)"', active_lines)
        required_steps = (
            "cargo fmt --all -- --check",
            "cargo clippy --workspace --all-targets --locked -- -D warnings",
            "cargo test --workspace --locked",
            "uv run --frozen ruff check .",
            "uv run --frozen ruff format --check .",
            'uv run --frozen pytest -q -m "not contract"',
            "python3 scripts/ci/hygiene.py --root .",
            "python3 scripts/ci/test_hygiene.py",
            "cargo build -p evm-atlas-cli --locked",
            "bash scripts/ci/contract.sh",
            "bash scripts/ci/corpus.sh",
            "bash scripts/ci/eval-gate.sh",
        )
        for step in required_steps:
            with self.subTest(step=step):
                self.assertTrue(
                    any(step in line for line in active_lines),
                    msg=f"check.sh does not invoke: {step}",
                )

        contract_lines = [line for line in active_lines if "scripts/ci/contract.sh" in line]
        self.assertEqual(len(contract_lines), 1)
        self.assertIn("EVM_ATLAS_BIN=", contract_lines[0])
        self.assertIn("EVM_ATLAS_REQUIRE_ENGINE=1", contract_lines[0])

        for rel_path in set(re.findall(r"scripts/[\w./-]+\.(?:sh|py)", text)):
            with self.subTest(script=rel_path):
                self.assertTrue((ROOT / rel_path).is_file())


class ContractGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td, self.root = init_temp_repo()
        self.addCleanup(self._td.cleanup)
        self.script = copy_script(CONTRACT_SCRIPT, self.root)

    def _write_schema(self) -> None:
        schema = self.root / "schemas" / "cli-v1.schema.json"
        schema.parent.mkdir(parents=True, exist_ok=True)
        schema.write_text("{}\n", encoding="utf-8")

    def _run(self, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return run_cmd(["bash", str(self.script)], cwd=self.root, env=env)

    def _env_with_cli(
        self,
        payload: str,
        *,
        exit_code: int = 0,
        name: str = "fake-evm-atlas",
    ) -> dict[str, str]:
        env = os.environ.copy()
        env["EVM_ATLAS_BIN"] = str(
            write_fake_cli(self.root, payload, exit_code=exit_code, name=name)
        )
        return env

    def test_inactive_when_schema_missing(self) -> None:
        env = os.environ.copy()
        env.pop("EVM_ATLAS_BIN", None)
        result = self._run(env)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("CLI contract v1 not introduced yet", result.stdout + result.stderr)

    def test_active_passes_with_valid_ndjson_header(self) -> None:
        self._write_schema()
        env = self._env_with_cli('{"contract":"evm-atlas.cli","version":"0.1.0"}\n')
        result = self._run(env)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("handshake passed", result.stdout + result.stderr)

    def test_active_passes_when_multiline_cli_handles_broken_pipe(self) -> None:
        self._write_schema()
        env = os.environ.copy()
        env["EVM_ATLAS_BIN"] = str(write_fake_broken_pipe_cli(self.root))
        result = self._run(env)
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertIn("handshake passed", result.stdout + result.stderr)

    def test_active_fails_when_cli_exits_nonzero(self) -> None:
        self._write_schema()
        env = self._env_with_cli(
            '{"contract":"evm-atlas.cli","version":"0.1.0"}\n',
            exit_code=7,
            name="fake-evm-atlas-nonzero",
        )
        result = self._run(env)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("handshake passed", result.stdout + result.stderr)

    def test_active_fails_on_empty_stdout(self) -> None:
        self._write_schema()
        env = self._env_with_cli("", name="fake-evm-atlas-empty")
        result = self._run(env)
        self.assertNotEqual(result.returncode, 0)

    def test_active_fails_on_malformed_json(self) -> None:
        self._write_schema()
        env = self._env_with_cli("not valid json\n", name="fake-evm-atlas-malformed")
        result = self._run(env)
        self.assertNotEqual(result.returncode, 0)

    def test_active_fails_when_header_record_missing(self) -> None:
        self._write_schema()
        payloads = {
            "no-header": '{"version":"0.1.0"}\n',
            "header-not-first": (
                '{"event":"notice"}\n{"contract":"evm-atlas.cli","version":"0.1.0"}\n'
            ),
        }
        for case, payload in payloads.items():
            with self.subTest(case=case):
                env = self._env_with_cli(payload, name=f"fake-evm-atlas-{case}")
                result = self._run(env)
                self.assertNotEqual(result.returncode, 0)

    def test_active_fails_on_wrong_contract_name(self) -> None:
        self._write_schema()
        env = self._env_with_cli(
            '{"contract":"evm-atlas.other","version":"0.1.0"}\n',
            name="fake-evm-atlas-wrong-contract",
        )
        result = self._run(env)
        self.assertNotEqual(result.returncode, 0)

    def test_active_fails_when_bin_env_unset(self) -> None:
        self._write_schema()
        env = os.environ.copy()
        env.pop("EVM_ATLAS_BIN", None)
        result = self._run(env)
        self.assertNotEqual(result.returncode, 0)


class CorpusGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td, self.root = init_temp_repo()
        self.addCleanup(self._td.cleanup)
        self.script = copy_script(CORPUS_SCRIPT, self.root)
        self.tools = self.root / "corpus" / "tools"

    def _write_validator(self, name: str, exit_code: int) -> None:
        self.tools.mkdir(parents=True, exist_ok=True)
        (self.tools / name).write_text(
            f"raise SystemExit({exit_code})\n",
            encoding="utf-8",
        )

    def _run(self) -> subprocess.CompletedProcess[str]:
        return run_cmd(["bash", str(self.script)], cwd=self.root)

    def test_inactive_when_validator_missing(self) -> None:
        result = self._run()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("gate inactive", result.stdout + result.stderr)

    def test_active_passes_when_validator_and_tests_pass(self) -> None:
        self._write_validator("validate.py", 0)
        self._write_validator("test_validate.py", 0)
        result = self._run()
        self.assertEqual(result.returncode, 0, msg=result.stderr)

    def test_active_fails_when_validator_fails(self) -> None:
        self._write_validator("validate.py", 3)
        self._write_validator("test_validate.py", 0)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)

    def test_active_fails_when_validator_tests_missing(self) -> None:
        self._write_validator("validate.py", 0)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)

    def test_active_fails_when_validator_tests_fail(self) -> None:
        self._write_validator("validate.py", 0)
        self._write_validator("test_validate.py", 2)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)


class EvalGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td, self.root = init_temp_repo()
        self.addCleanup(self._td.cleanup)
        self.script = copy_script(EVAL_GATE_SCRIPT, self.root)

    def _activate(self) -> Path:
        manifest = self.root / "corpus" / "golden" / "manifest.toml"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text("[corpus]\n", encoding="utf-8")
        return manifest.parent

    def _run(
        self, env: dict[str, str] | None = None, *, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        return run_cmd(["bash", str(self.script)], cwd=cwd or self.root, env=env)

    def _env_with_cargo(self, bin_dir: Path, runner_temp: Path) -> dict[str, str]:
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["RUNNER_TEMP"] = str(runner_temp)
        return env

    def test_inactive_when_manifest_missing(self) -> None:
        result = self._run()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("gate inactive", result.stdout + result.stderr)

    def test_active_runs_cargo_eval_with_quoted_runner_temp(self) -> None:
        golden_dir = self._activate()
        bin_dir, log = write_fake_cargo(self.root, output='{"ok":true}\n')
        runner_temp = self.root / "runner temp"
        runner_temp.mkdir()
        result = self._run(
            self._env_with_cargo(bin_dir, runner_temp),
            cwd=golden_dir,
        )
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertEqual(
            log.read_text(encoding="utf-8").splitlines(),
            [
                "run",
                "--release",
                "--locked",
                "-p",
                "evm-atlas-cli",
                "--",
                "eval",
                "--corpus",
                "corpus/golden",
                "--baseline",
                "corpus/golden/baseline.json",
                "--format",
                "ndjson",
            ],
        )
        self.assertEqual((runner_temp / "eval.ndjson").read_text(encoding="utf-8"), '{"ok":true}\n')

    def test_active_propagates_cargo_failure(self) -> None:
        self._activate()
        bin_dir, _ = write_fake_cargo(self.root, exit_code=5)
        runner_temp = self.root / "runner-temp"
        runner_temp.mkdir()
        result = self._run(self._env_with_cargo(bin_dir, runner_temp))
        self.assertNotEqual(result.returncode, 0)


class LabelsScriptTests(unittest.TestCase):
    def test_safe_invocation_declares_core_and_stream_labels(self) -> None:
        invocations, result = run_labels_with_fake_gh()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertTrue(invocations)
        labels: set[str] = set()
        for argv in invocations:
            self.assertGreaterEqual(len(argv), 4)
            self.assertEqual(argv[0:2], ["label", "create"])
            self.assertIn("--repo", argv)
            repo_index = argv.index("--repo")
            self.assertEqual(argv[repo_index + 1], "example/repo")
            self.assertIn("--force", argv)
            self.assertIn("--color", argv)
            color_index = argv.index("--color")
            self.assertRegex(argv[color_index + 1], r"^[0-9a-f]{6}$")
            labels.add(argv[2])

        self.assertEqual(len(labels), len(invocations))
        for label in CORE_SWARM_LABELS:
            self.assertIn(label, labels)
        for stream in documented_streams():
            self.assertIn(f"stream:{stream}", labels)

    def test_requires_repo_argument_without_calling_gh(self) -> None:
        invocations, result = run_labels_with_fake_gh(args=[])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("usage: labels.sh OWNER/REPO", result.stdout + result.stderr)
        self.assertEqual(invocations, [])

    def test_script_structure_is_safe_and_idempotent(self) -> None:
        text = LABELS_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("gh label create", text)
        self.assertIn("--force", text)
        self.assertIn("${1:?usage: labels.sh OWNER/REPO}", text)
        self.assertNotIn("gh label delete", text)


if __name__ == "__main__":
    unittest.main()
