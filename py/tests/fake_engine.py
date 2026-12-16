#!/usr/bin/env python3
"""Fake `evm-atlas` binary speaking NDJSON contract v1, for offline engine client tests.

`FAKE_ENGINE_SCENARIO` picks the behavior (default `ok`); `FAKE_ENGINE_LOG`, if set, gets one
JSON line per invocation with its argv. `analyze --input -` reads one hex bytecode per non-empty
stdin line, indexed from 0, and emits a `contract` record for valid hex and an `error` record
(exit 3) for invalid hex. Record shapes follow the contract v1 proposal in issue #13.
"""

import hashlib
import json
import os
import sys
import time


def emit(**record):
    # Raw UTF-8 like serde_json: U+2028, U+2029, and U+0085 stay unescaped inside strings.
    sys.stdout.flush()
    sys.stdout.buffer.write((json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()


def header(command, version=1):
    emit(
        type="header",
        contract="evm-atlas.cli",
        contract_version=version,
        command=command,
        engine_version="0.0.0-fake",
    )


def summary(items, ok, errors, exit_code):
    emit(type="summary", items=items, ok=ok, errors=errors, exit_code=exit_code)
    return exit_code


def contract(index, raw, scenario):
    extra = {}
    if scenario == "unicode":
        extra["skeleton"] = "line\u2028sep\u2029para\u0085next \u00e9"
    record = dict(
        type="contract",
        index=index,
        codehash="0x" + hashlib.sha256(raw).hexdigest(),
        raw_len=len(raw),
        exec_len=len(raw),
        instruction_count=len(raw),
        block_count=1,
        functions=[
            {"selector": "0x18160ddd", "mutability": "view", "entry_pc": 25},
            {"selector": "0xa9059cbb", "mutability": "nonpayable", "entry_pc": 40},
        ],
        events=[{"topic0": "0x" + "dd" * 32, "log_arity": 3, "pc": 77}],
        has_fallback_or_receive=False,
        proxy={"kind": "none", "static_target": None},
        metadata=None,
        **extra,
    )
    if scenario == "missing_field":
        del record["functions"][0]["selector"]
    emit(**record)


def main(argv):
    scenario = os.environ.get("FAKE_ENGINE_SCENARIO", "ok")
    log = os.environ.get("FAKE_ENGINE_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps(argv) + "\n")

    requested = 1
    if argv[:1] == ["--contract-version"]:
        requested, argv = int(argv[1]), argv[2:]
    supported = 2 if scenario in ("mismatch", "refuse") else 1
    command = argv[0] if argv else ""

    if command == "version" and scenario != "refuse":
        # A mismatching engine still answers `version`, so the handshake can report it.
        header("version", supported)
        emit(
            type="version",
            contract="evm-atlas.cli",
            contract_version=supported,
            engine_version="0.0.0-fake",
            analysis_version=7,
        )
        return summary(0, 0, 0, 0)

    if requested != supported:
        header(command, supported)
        emit(
            type="error",
            index=None,
            code="unsupported_contract_version",
            message=f"contract version {requested} is unsupported; engine speaks {supported}",
        )
        return summary(0, 0, 1, 4)
    if command != "analyze" or scenario == "usage":
        sys.stderr.write("error: unexpected argument '--bogus'\n")
        return 2
    if scenario == "fatal":
        sys.stdout.write("not json at all\n")
        sys.stderr.write("panic: disk full\n")
        return 1
    if scenario == "sleep":
        time.sleep(30)

    header("analyze")
    emit(type="progress", done=0)  # a record type this client does not know
    lines = [line.strip() for line in sys.stdin.read().splitlines() if line.strip()]
    errors = 0
    for index, line in enumerate(lines):
        try:
            raw = bytes.fromhex(line.removeprefix("0x"))
        except ValueError:
            emit(type="error", index=index, code="invalid_hex", message=f"bad hex at {index}")
            errors += 1
            continue
        contract(index, raw, scenario)
    exit_code = 3 if errors else 0
    if scenario == "truncated":
        return exit_code
    return summary(len(lines), len(lines) - errors, errors, exit_code)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
