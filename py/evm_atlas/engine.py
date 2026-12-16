"""The single Python interface to the Rust `evm-atlas` CLI (NDJSON contract v1).

Machine-mode commands write UTF-8 NDJSON to stdout: a leading `header` record, payload records,
and a trailing `summary` record. Human logs go to stderr. Exit codes are fixed: `0` ok, `1` fatal,
`2` usage, `3` item errors (payload still valid), `4` schema/version refusal. A stream without a
trailing `summary` is truncated and fails even on exit 0.

Records this client understands (all others are ignored, unknown fields are kept in `.extra`):

    {"type": "header", "contract": "evm-atlas.cli", "contract_version": 1, "command": "...",
     "engine_version": "..."}
    {"type": "version", "contract": "evm-atlas.cli", "contract_version": 1,
     "engine_version": "...", ...}
    {"type": "contract", "index": 0, "codehash": "0x...", "functions": [{"selector": "0x...",
     "mutability": "view", ...}], "events": [{"topic0": "0x...", ...}], ...}
    {"type": "error", "index": 0, "code": "invalid_hex", "message": "..."}  # index null: fatal
    {"type": "summary", "items": 1, "ok": 1, "errors": 0, "exit_code": 0}

Every invocation passes the global `--contract-version 1`, so an engine that cannot speak v1
refuses with exit 4. `analyze --input -` reads one hex bytecode per non-empty line, indexed from 0.

Stdlib only. No other module in `evm_atlas` should start the engine process itself.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONTRACT = "evm-atlas.cli"
CONTRACT_VERSION = 1
BIN_ENV = "EVM_ATLAS_BIN"
BIN_NAME = "evm-atlas"
DEFAULT_TIMEOUT = 300.0

EXIT_OK = 0
EXIT_FATAL = 1
EXIT_USAGE = 2
EXIT_ITEM_ERRORS = 3
EXIT_REFUSED = 4

_REPO_ROOT = Path(__file__).resolve().parents[2]


class EngineError(Exception):
    """Base class for every failure to get a valid result from the engine."""

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        exit_code: int | None = None,
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.exit_code = exit_code
        self.stderr = stderr


class EngineNotFound(EngineError):
    """No engine binary could be located."""


class EngineContractMismatch(EngineError):
    """The engine speaks a different contract or version (handshake mismatch or exit 4)."""


class EngineUsageError(EngineError):
    """The engine rejected the command line (exit 2)."""


class EngineFatalError(EngineError):
    """The engine failed as a whole (exit 1 or an undocumented exit code)."""


class EngineProtocolError(EngineError):
    """Stdout broke the NDJSON framing, e.g. `truncated_stream` or `invalid_json`."""


class EngineTimeout(EngineError):
    """The engine did not finish within the timeout; the process was killed."""


class EngineItemErrors(EngineError):
    """Some items failed (exit 3) and the caller asked for `strict=True`."""

    def __init__(self, message: str, *, result: EngineResult) -> None:
        super().__init__(
            message, code="item_errors", exit_code=result.exit_code, stderr=result.stderr
        )
        self.result = result


def _split(record: Mapping[str, Any], known: tuple[str, ...]) -> dict[str, Any]:
    return {k: v for k, v in record.items() if k not in known and k != "type"}


@dataclass(frozen=True)
class Function:
    selector: str
    mutability: str | None
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_json(cls, obj: Mapping[str, Any]) -> Function:
        return cls(
            selector=obj["selector"],
            mutability=obj.get("mutability"),
            extra=_split(obj, ("selector", "mutability")),
        )


@dataclass(frozen=True)
class Event:
    topic0: str
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_json(cls, obj: Mapping[str, Any]) -> Event:
        return cls(topic0=obj["topic0"], extra=_split(obj, ("topic0",)))


@dataclass(frozen=True)
class ContractSummary:
    codehash: str
    functions: tuple[Function, ...] = ()
    events: tuple[Event, ...] = ()
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_json(cls, obj: Mapping[str, Any]) -> ContractSummary:
        return cls(
            codehash=obj["codehash"],
            functions=tuple(Function.from_json(f) for f in obj.get("functions") or ()),
            events=tuple(Event.from_json(e) for e in obj.get("events") or ()),
            extra=_split(obj, ("codehash", "functions", "events")),
        )


@dataclass(frozen=True)
class ItemError:
    code: str
    message: str
    index: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_json(cls, obj: Mapping[str, Any]) -> ItemError:
        return cls(
            code=str(obj.get("code", "unknown")),
            message=str(obj.get("message", "")),
            index=obj.get("index"),
            extra=_split(obj, ("code", "message", "index")),
        )


@dataclass(frozen=True)
class EngineVersion:
    contract: str
    contract_version: int
    engine_version: str | None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EngineResult:
    header: dict[str, Any]
    summary: dict[str, Any]
    exit_code: int
    contracts: tuple[ContractSummary, ...] = ()
    errors: tuple[ItemError, ...] = ()
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.exit_code == EXIT_OK and not self.errors


def resolve_binary(*, env: Mapping[str, str] | None = None, repo_root: Path | None = None) -> Path:
    """Find the engine: `$EVM_ATLAS_BIN`, then `evm-atlas` on `PATH`, then
    `<repo>/target/release/evm-atlas`, then `<repo>/target/debug/evm-atlas`."""
    env = os.environ if env is None else env
    explicit = env.get(BIN_ENV)
    if explicit:
        path = Path(explicit)
        if path.is_file():
            return path
        raise EngineNotFound(f"{BIN_ENV} points to {explicit!r}, which is not a file")
    on_path = shutil.which(BIN_NAME, path=env.get("PATH"))
    if on_path:
        return Path(on_path)
    root = _REPO_ROOT if repo_root is None else repo_root
    for profile in ("release", "debug"):
        candidate = root / "target" / profile / BIN_NAME
        if candidate.is_file():
            return candidate
    raise EngineNotFound(
        f"{BIN_NAME} not found via {BIN_ENV}, PATH, or target/{{release,debug}}. "
        "Build it with `cargo build --release -p evm-atlas-cli` or set "
        f"{BIN_ENV}."
    )


def _parse_stream(stdout: str, stderr: str, exit_code: int) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    # Split on "\n" only: `str.splitlines()` also splits on U+2028, U+2029, and U+0085, which
    # serde_json writes unescaped inside strings.
    for lineno, line in enumerate(stdout.split("\n"), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as e:
            raise EngineProtocolError(
                f"stdout line {lineno} is not JSON: {e}",
                code="invalid_json",
                exit_code=exit_code,
                stderr=stderr,
            ) from e
        if not isinstance(rec, dict) or not isinstance(rec.get("type"), str):
            raise EngineProtocolError(
                f"stdout line {lineno} is not a typed record",
                code="invalid_record",
                exit_code=exit_code,
                stderr=stderr,
            )
        records.append(rec)
    return records


def _first_error(records: list[dict[str, Any]]) -> ItemError | None:
    for rec in records:
        if rec["type"] == "error":
            return ItemError.from_json(rec)
    return None


class Engine:
    """Runs the `evm-atlas` binary and parses its NDJSON contract v1 output."""

    def __init__(
        self,
        binary: str | os.PathLike[str] | None = None,
        *,
        timeout: float | None = DEFAULT_TIMEOUT,
    ) -> None:
        self.binary = Path(binary) if binary is not None else resolve_binary()
        self.timeout = timeout
        self._version: EngineVersion | None = None

    def version(self) -> EngineVersion:
        """Return the handshake, running `version --format ndjson` once per instance."""
        if self._version is None:
            _, records, stderr = self._run(["version", "--format", "ndjson"], timeout=None)
            rec = next((r for r in records if r["type"] == "version"), None) or records[0]
            got = (rec.get("contract"), rec.get("contract_version"))
            if got != (CONTRACT, CONTRACT_VERSION):
                raise EngineContractMismatch(
                    f"engine speaks {got[0]!r} v{got[1]!r}, "
                    f"client expects {CONTRACT!r} v{CONTRACT_VERSION}",
                    code="contract_mismatch",
                    stderr=stderr,
                )
            self._version = EngineVersion(
                contract=CONTRACT,
                contract_version=CONTRACT_VERSION,
                engine_version=rec.get("engine_version"),
                extra=_split(rec, ("contract", "contract_version", "engine_version")),
            )
        return self._version

    def analyze(
        self,
        bytecodes: str | Iterable[str],
        *,
        include: Iterable[str] = (),
        strict: bool = False,
        timeout: float | None = None,
    ) -> EngineResult:
        """Analyze hex runtime bytecodes, one per input line on stdin.

        Item errors (exit 3) come back in `result.errors`, or raise `EngineItemErrors` when
        `strict` is true. Every other failure raises an `EngineError` subclass."""
        self.version()
        if isinstance(bytecodes, str):
            bytecodes = [bytecodes]
        args = ["analyze", "--format", "ndjson", "--input", "-"]
        include = list(include)
        if include:
            args += ["--include", ",".join(include)]
        lines = [code.strip() for code in bytecodes]
        # The engine skips blank lines when numbering items, so a blank or multi-line input
        # would shift every later `index` away from the caller's list position.
        if any(not code or "\n" in code for code in lines):
            raise ValueError("each bytecode must be a non-empty single-line hex string")
        stdin = "".join(f"{code}\n" for code in lines)
        exit_code, records, stderr = self._run(args, stdin=stdin, timeout=timeout)
        try:
            contracts = tuple(
                ContractSummary.from_json(r) for r in records if r["type"] == "contract"
            )
            errors = tuple(ItemError.from_json(r) for r in records if r["type"] == "error")
        except (KeyError, TypeError, AttributeError) as e:
            raise EngineProtocolError(
                f"malformed record: {type(e).__name__}: {e}",
                code="invalid_record",
                exit_code=exit_code,
                stderr=stderr,
            ) from e
        result = EngineResult(
            header=records[0],
            summary=records[-1],
            exit_code=exit_code,
            contracts=contracts,
            errors=errors,
            stderr=stderr,
        )
        if strict and exit_code == EXIT_ITEM_ERRORS:
            raise EngineItemErrors(f"{len(result.errors)} item error(s)", result=result)
        return result

    def _run(
        self, args: list[str], *, stdin: str | None = None, timeout: float | None
    ) -> tuple[int, list[dict[str, Any]], str]:
        timeout = self.timeout if timeout is None else timeout
        try:
            proc = subprocess.run(
                [str(self.binary), "--contract-version", str(CONTRACT_VERSION), *args],
                input=stdin,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as e:
            raise EngineTimeout(
                f"{BIN_NAME} {args[0]} timed out after {timeout}s",
                code="timeout",
                stderr=_text(e.stderr),
            ) from e
        except OSError as e:
            raise EngineNotFound(f"cannot execute {self.binary}: {e}", code="exec_failed") from e

        code, stderr = proc.returncode, proc.stderr
        if code not in (EXIT_OK, EXIT_ITEM_ERRORS):
            try:
                err = _first_error(_parse_stream(proc.stdout, stderr, code))
            except EngineProtocolError:
                err = None
            message = err.message if err else (stderr.strip() or f"exit code {code}")
            cls = {
                EXIT_USAGE: EngineUsageError,
                EXIT_REFUSED: EngineContractMismatch,
            }.get(code, EngineFatalError)
            raise cls(message, code=err.code if err else None, exit_code=code, stderr=stderr)
        records = _parse_stream(proc.stdout, stderr, code)
        if not records or records[0]["type"] != "header":
            raise EngineProtocolError(
                "stream does not start with a header record",
                code="missing_header",
                exit_code=code,
                stderr=stderr,
            )
        if records[-1]["type"] != "summary":
            raise EngineProtocolError(
                "stream ended without a summary record",
                code="truncated_stream",
                exit_code=code,
                stderr=stderr,
            )
        return code, records, stderr


def _text(data: str | bytes | None) -> str:
    if data is None:
        return ""
    return data.decode("utf-8", "replace") if isinstance(data, bytes) else data
