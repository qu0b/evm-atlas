#!/usr/bin/env python3
"""Fake `evm-atlas` binary speaking NDJSON contract v1, for offline engine client tests.

`FAKE_ENGINE_SCENARIO` picks the behavior (default `ok`); `FAKE_ENGINE_LOG`, if set, gets one
JSON line per invocation with its argv. `analyze` reads one hex bytecode per stdin line, emits a
`contract` record for valid hex and an `error` record (exit 3) for invalid hex.
"""

import hashlib
import json
import os
import sys
import time


def emit(**record):
    sys.stdout.write(json.dumps(record) + "\n")


def header(command, version=1):
    emit(type="header", contract="evm-atlas.cli", contract_version=version, command=command)


def main(argv):
    scenario = os.environ.get("FAKE_ENGINE_SCENARIO", "ok")
    log = os.environ.get("FAKE_ENGINE_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps(argv) + "\n")
    command = argv[0] if argv else ""

    if command == "version":
        version = 2 if scenario == "mismatch" else 1
        header("version", version)
        emit(
            type="version",
            contract="evm-atlas.cli",
            contract_version=version,
            engine_version="0.0.0-fake",
            analysis_version=7,
        )
        emit(type="summary", ok=1, errors=0)
        return 0

    if command != "analyze" or scenario == "usage":
        sys.stderr.write("error: unexpected argument '--bogus'\n")
        return 2
    if scenario == "refuse":
        header("analyze")
        emit(type="error", code="schema_refused", message="store schema v9 is newer than engine")
        return 4
    if scenario == "fatal":
        sys.stdout.write("not json at all\n")
        sys.stderr.write("panic: disk full\n")
        return 1
    if scenario == "sleep":
        time.sleep(30)

    header("analyze")
    emit(type="progress", done=0)  # a record type this client does not know
    ok = errors = 0
    for index, line in enumerate(sys.stdin.read().splitlines()):
        code = line.strip().removeprefix("0x")
        try:
            raw = bytes.fromhex(code)
        except ValueError:
            emit(type="error", index=index, code="invalid_hex", message=f"bad hex at {index}")
            errors += 1
            continue
        emit(
            type="contract",
            index=index,
            codehash="0x" + hashlib.sha256(raw).hexdigest(),
            raw_len=len(raw),
            functions=[
                {"selector": "0x18160ddd", "mutability": "view", "entry_pc": 25},
                {"selector": "0xa9059cbb", "mutability": "nonpayable", "future": [1, 2]},
            ],
            events=[{"topic0": "0x" + "dd" * 32, "log_arity": 3}],
            proxy={"kind": "none"},
        )
        ok += 1
    if scenario != "truncated":
        emit(type="summary", ok=ok, errors=errors)
    return 3 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
