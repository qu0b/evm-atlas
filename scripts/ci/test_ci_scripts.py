#!/usr/bin/env python3
"""Offline tests for the repository CI gate shell scripts and swarm label setup (stdlib only)."""

from __future__ import annotations

import os
import re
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


def write_fake_cli(root: Path, stdout_line: str) -> Path:
    cli = root / "fake-evm-atlas"
    cli.write_text(
        f"#!/usr/bin/env bash\nset -euo pipefail\nprintf '%s\\n' '{stdout_line}'\n",
        encoding="utf-8",
    )
    cli.chmod(0o755)
    return cli


def documented_streams() -> set[str]:
    text = (ROOT / "SWARM.md").read_text(encoding="utf-8")
    return set(re.findall(r"^\|\s*`([a-z][a-z0-9-]+)`\s*\|", text, flags=re.MULTILINE))


def run_labels_with_fake_gh() -> tuple[list[list[str]], subprocess.CompletedProcess[str]]:
    td, root = init_temp_repo()
    try:
        fake_bin = root / "bin"
        fake_bin.mkdir()
        log = root / "gh.log"
        fake_gh = fake_bin / "gh"
        fake_gh.write_text(
            '#!/usr/bin/env bash\nset -euo pipefail\nprintf "%s\\n" "$*" >> "$GH_LOG"\n',
            encoding="utf-8",
        )
        fake_gh.chmod(0o755)
        script = copy_script(LABELS_SCRIPT, root)
        env = os.environ.copy()
        env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"
        env["GH_LOG"] = str(log)
        result = run_cmd(["bash", str(script), "example/repo"], cwd=root, env=env)
        lines = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        return [line.split() for line in lines], result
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

    def test_inactive_when_schema_missing(self) -> None:
        env = os.environ.copy()
        env.pop("EVM_ATLAS_BIN", None)
        result = self._run(env)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("CLI contract v1 not introduced yet", result.stdout + result.stderr)

    def test_active_passes_with_valid_ndjson_header(self) -> None:
        self._write_schema()
        env = os.environ.copy()
        env["EVM_ATLAS_BIN"] = str(
            write_fake_cli(self.root, '{"contract":"evm-atlas.cli","version":"0.1.0"}')
        )
        result = self._run(env)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("handshake passed", result.stdout + result.stderr)

    def test_active_fails_on_malformed_json(self) -> None:
        self._write_schema()
        env = os.environ.copy()
        env["EVM_ATLAS_BIN"] = str(write_fake_cli(self.root, "not valid json"))
        result = self._run(env)
        self.assertNotEqual(result.returncode, 0)

    def test_active_fails_on_wrong_contract_version(self) -> None:
        self._write_schema()
        env = os.environ.copy()
        env["EVM_ATLAS_BIN"] = str(
            write_fake_cli(self.root, '{"contract":"evm-atlas.other","version":"0.1.0"}')
        )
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

    def test_active_fails_when_validator_tests_fail(self) -> None:
        self._write_validator("validate.py", 0)
        self._write_validator("test_validate.py", 2)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)


class EvalGateTests(unittest.TestCase):
    def test_inactive_on_current_main(self) -> None:
        self.assertFalse((ROOT / "corpus" / "golden" / "manifest.toml").exists())
        result = run_cmd(["bash", str(EVAL_GATE_SCRIPT)], cwd=ROOT)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("gate inactive", result.stdout + result.stderr)


class LabelsScriptTests(unittest.TestCase):
    def test_safe_invocation_declares_core_and_stream_labels(self) -> None:
        invocations, result = run_labels_with_fake_gh()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertTrue(invocations)
        labels: set[str] = set()
        for argv in invocations:
            self.assertGreaterEqual(len(argv), 3)
            self.assertEqual(argv[0:2], ["label", "create"])
            self.assertIn("--repo", argv)
            self.assertIn("example/repo", argv)
            self.assertIn("--force", argv)
            labels.add(argv[2])

        for label in CORE_SWARM_LABELS:
            self.assertIn(label, labels)
        for stream in documented_streams():
            self.assertIn(f"stream:{stream}", labels)

    def test_requires_repo_argument_without_calling_gh(self) -> None:
        result = run_cmd(["bash", str(LABELS_SCRIPT)], cwd=ROOT)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("usage: labels.sh OWNER/REPO", result.stdout + result.stderr)

    def test_script_structure_is_safe_and_idempotent(self) -> None:
        text = LABELS_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("gh label create", text)
        self.assertIn("--force", text)
        self.assertIn("${1:?usage: labels.sh OWNER/REPO}", text)
        self.assertNotIn("gh label delete", text)


if __name__ == "__main__":
    unittest.main()
