#!/usr/bin/env python3
"""Offline unit tests for scripts/dev/solc-from-soljson.cjs (stdlib only, needs node)."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

WRAPPER = Path(__file__).with_name("solc-from-soljson.cjs")
ASK = ["--combined-json", "bin-runtime,srcmap-runtime"]
ASK_CREATION = ["--combined-json", "bin,srcmap"]

# Has the interface of the real builds. Its "runtime code" shows what it was called with.
SOLJSON = """
const functions = {
  version: () => '0.3.6-3fc68da5/Release-Emscripten/clang',
  compileJSON: (source, optimize) => {
    if (source === 'broken') return JSON.stringify({ errors: ['1:1: Error: broken', 'more'] });
    if (source === 'too old') return JSON.stringify({ contracts: { A: { bytecode: '6001' } } });
    const code = Buffer.from(`${optimize}${source}`).toString('hex');
    return JSON.stringify({ contracts: { A: { bytecode: '6001', runtimeBytecode: code } } });
  },
};
module.exports = { cwrap: (name) => functions[name] };
"""

# The same for later builds. `cwrap` fails for a function that they do not have.
STANDARD = """
const functions = {
  %s: () => '0.5.3-nightly.2018.12.20+commit.245ec29c.Emscripten.clang',
  %s: (input, callback) => JSON.stringify({ callback, sources: JSON.parse(input).sources }),
};
module.exports = {
  cwrap: (name) => functions[name] || process.abort(),
  ...Object.fromEntries(Object.entries(functions).map(([name, f]) => ['_' + name, f])),
};
"""


class SolcFromSoljson(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "soljson.js").write_text(SOLJSON)
        self.solc = root / "solc"
        shutil.copy(WRAPPER, self.solc)

    def run_solc(self, options: list[str], source: str = "") -> subprocess.CompletedProcess[str]:
        # The verifier runs compilers in an empty directory.
        with tempfile.TemporaryDirectory() as empty:
            return subprocess.run(
                [self.solc, *options], input=source, capture_output=True, text=True, cwd=empty
            )

    def runtime(self, options: list[str], source: str) -> str:
        out = json.loads(self.run_solc(options, source).stdout)
        self.assertEqual(out["sourceList"], ["<stdin>"])
        self.assertEqual(out["version"], "0.3.6-3fc68da5/Release-Emscripten/clang")
        return bytes.fromhex(out["contracts"]["A"]["bin-runtime"]).decode()

    def test_source_and_optimizer_reach_the_compiler(self) -> None:
        source = "contract Ä {}\n" * 20_000
        self.assertEqual(self.runtime(ASK, source), "0" + source)
        self.assertEqual(self.runtime([*ASK, "--optimize"], "A"), "1A")
        self.assertEqual(self.runtime([*ASK, "--optimize", "--optimize-runs", "200"], "A"), "1A")

    def test_the_code_with_the_constructor_has_its_own_name(self) -> None:
        for source in ("A", "too old"):
            out = json.loads(self.run_solc([*ASK_CREATION, "--optimize"], source).stdout)
            self.assertEqual(out["contracts"], {"A": {"bin": "6001"}})
            self.assertEqual(out["sourceList"], ["<stdin>"])

    def test_what_cannot_be_done_is_refused(self) -> None:
        for options in (
            [],
            ["--optimize"],
            ["--combined-json"],
            ["--combined-json", "toString"],
            ["--combined-json", "bin,srcmap-runtime"],
            [*ASK, "--optimize", "--optimize-runs", "1"],
            [*ASK, "--optimize-runs"],
            [*ASK, "--evm-version", "homestead"],
            ["--combined-json", "bin"],
            ["--standard-json"],
            ["--version", "--optimize"],
        ):
            out = self.run_solc(options, "A")
            self.assertEqual((out.returncode, out.stdout), (1, ""), options)
            self.assertIn("not supported", out.stderr)

    def test_standard_json_of_both_interfaces(self) -> None:
        sources = {"A.sol": {"content": "contract Ä {}\n" * 20_000}}
        for names in (("version", "compileStandard"), ("solidity_version", "solidity_compile")):
            (self.solc.parent / "soljson.js").write_text(STANDARD % names)
            out = self.run_solc(["--standard-json"], json.dumps({"sources": sources}))
            # Without a callback, a file that is missing is an error of the compiler.
            self.assertEqual(json.loads(out.stdout), {"callback": 0, "sources": sources})
            out = self.run_solc(["--version"])
            self.assertIn("Version: 0.5.3-nightly.2018.12.20+commit.245ec29c", out.stdout)
            out = self.run_solc(["--standard-json", "--allow-paths", "/"], "{}")
            self.assertEqual((out.returncode, out.stdout), (1, ""))

    def test_webassembly_starts_with_the_memory_that_the_verifier_allows(self) -> None:
        # Usually, V8 reserves more addresses for each memory than the 4 GiB of `COMPILER_LIMITS`.
        with (self.solc.parent / "soljson.js").open("a") as soljson:
            soljson.write("new WebAssembly.Memory({ initial: 256, maximum: 32768 });")
        limited = ["sh", "-c", 'ulimit -v 4194304 2>/dev/null; exec "$0" --version', self.solc]
        out = subprocess.run(limited, capture_output=True, text=True)
        self.assertEqual((out.returncode, out.stderr), (0, ""))

    def test_errors_of_the_compiler_are_shown(self) -> None:
        out = self.run_solc(ASK, "broken")
        self.assertEqual((out.returncode, out.stdout), (1, ""))
        self.assertEqual(out.stderr, "1:1: Error: broken\nmore\n")
        # The code with the constructor is not a substitute.
        out = self.run_solc(ASK, "too old")
        self.assertEqual((out.returncode, out.stdout), (1, ""))
        self.assertIn("does not return the runtime code", out.stderr)

    def test_version(self) -> None:
        out = self.run_solc(["--version"])
        self.assertEqual(out.stdout, "Version: 0.3.6-3fc68da5/Release-Emscripten/clang\n")

    def test_a_link_uses_the_compiler_next_to_it(self) -> None:
        self.solc.unlink()
        self.solc.symlink_to(WRAPPER)
        self.assertEqual(self.runtime(ASK, "A"), "0A")


if __name__ == "__main__":
    unittest.main()
