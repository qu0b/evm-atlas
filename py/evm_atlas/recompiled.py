"""Catalogs of real contracts, compiled again with other settings.

Generated programs cover the settings but are small and made by one author. Real ones are neither, but
most of them use the few settings that projects start with. Here the sources of a dev catalog meet settings
drawn as for generated programs, and often a newer release. Ground truth is the compiler's own ABI and layout.

It is as exact as for real contracts, not as for generated ones: sources declare variables that nothing uses.

Libraries that are linked and immutables get made-up values, so the code runs, but not with a meaning.
"""

from __future__ import annotations

import json
import random
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple

import httpx

from .code_truth import count_instructions
from .generated import (
    CRASHED,
    MAX_CODE_SIZE,
    Compiler,
    Version,
    deploy,
    random_settings,
    rare_settings,
    run_standard_json,
)
from .limits import LIMITS
from .sourcify import fetch_sourcify_contract, find_rust_cli, ingest_verified_contracts
from .split import is_blind, keccak_hex, mark_split

_ATTEMPTS = 4  # per contract, with other settings each time
_BATCH = 50  # contracts that are lost if a run is stopped
_WITH_LAYOUT: Version = (0, 5, 13)
_WITHOUT_METADATA: Version = (0, 8, 18)  # the first that can leave it out
_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")
# What the sources need to compile at all. The rest is drawn.
_KEPT_SETTINGS = ("remappings", "libraries")
# Before 0.5 this has the name of the library, later its hash. It takes the room of an address.
_UNLINKED = re.compile(r"__.{38}")


class Recompiled(NamedTuple):
    address: str  # of the contract that has the sources
    name: str
    compiler: Compiler
    settings: dict[str, Any]
    output: dict[str, Any]
    code: bytes


def _line(version: Version, compilers: Sequence[Compiler]) -> list[Compiler]:
    """Compilers that are not older, and that break nothing on purpose."""
    return [c for c in compilers if c.version[:2] == version[:2] and c.version >= version]


def _choose_compiler(
    rng: random.Random, version: Version, compilers: Sequence[Compiler], *, newer: bool
) -> Compiler | None:
    """The contract's own release if it is there and nothing `newer` is wanted."""
    line = _line(version, compilers)
    own = [] if newer else [c for c in line if c.version == version]
    return rng.choice(own or line) if line else None


def _release(text: Any) -> Version | None:
    match = _VERSION.match(str(text).lstrip("v"))
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def _refusal(output: Mapping[str, Any]) -> str | None:
    errors = [e for e in output.get("errors") or () if e.get("severity") == "error"]
    if not errors:
        return None
    messages = " ".join(str(e.get("message")) for e in errors)
    if "too deep" in messages:
        return "stack_too_deep"
    return "other_release" if "requires different compiler version" in messages else "refused"


def recompile(
    address: str,
    given: Any,
    compilers: Sequence[Compiler],
    rng: random.Random,
    *,
    rare: bool = False,
    metadata: bool = True,
) -> Recompiled | str:
    """Compile the sources that Sourcify has for `address` with drawn settings, or tell why not.

    Without `metadata` the code does not name its compiler. Nothing else changes, so both builds can be
    compared.
    """
    given = given if isinstance(given, dict) else {}
    compilation, request = given.get("compilation") or {}, given.get("stdJsonInput") or {}
    file, _, name = str(compilation.get("fullyQualifiedName") or "").rpartition(":")
    release = _release(compilation.get("compilerVersion"))
    if not file or release is None or not request.get("sources"):
        return "no_sources"
    if request.get("language", "Solidity") != "Solidity":
        return "not_solidity"
    if not metadata:
        compilers = [c for c in compilers if c.version >= _WITHOUT_METADATA]
    kept = {k: v for k in _KEPT_SETTINGS if (v := (request.get("settings") or {}).get(k))}
    outcome = ""
    for attempt in range(_ATTEMPTS):
        # Many sources accept one release only, so the last attempts stay with it.
        compiler = _choose_compiler(rng, release, compilers, newer=attempt < _ATTEMPTS // 2)
        if compiler is None:
            return "no_compiler"
        settings = kept | (rare_settings if rare else random_settings)(rng, compiler.version)
        if not metadata:
            settings["metadata"] = {"bytecodeHash": "none", "appendCBOR": False}
        outputs = ["abi", "evm.deployedBytecode"]
        if compiler.version >= _WITH_LAYOUT:
            outputs.append("storageLayout")
        output = run_standard_json(
            compiler,
            {
                "language": "Solidity",
                "sources": request["sources"],
                "settings": {**settings, "outputSelection": {file: {name: outputs}}},
            },
        )
        if output is None:
            outcome = CRASHED
            continue
        if reason := _refusal(output):
            outcome = reason
            continue
        contract = ((output.get("contracts") or {}).get(file) or {}).get(name)
        if contract is None:
            return "no_target"
        runtime = contract["evm"]["deployedBytecode"]
        library = keccak_hex(address.encode())[2:42]
        runtime["object"] = _UNLINKED.sub(library, runtime["object"])
        code = deploy(contract)
        if not code:
            return "no_code"  # an interface or an abstract contract
        if len(code) <= MAX_CODE_SIZE:
            return Recompiled(address, name, compiler, settings, contract, code)
        outcome = "too_large"  # EIP-170
    return outcome


def _ingest(done: Sequence[Recompiled], db_path: Path, cli_bin: Path) -> None:
    records, ground_truth = [], {}
    for item in done:
        # Not a real address: the catalog links code to its ground truth by address.
        address = keccak_hex(item.code)[:42]
        records.append({"address": address, "bytecode": "0x" + item.code.hex()})
        source_map = item.output["evm"]["deployedBytecode"].get("sourceMap")
        ground_truth[address] = {
            "source_provider": "recompiled",
            "contract_name": item.name,
            "compiler": item.compiler.name,
            "compiler_version": item.compiler.full_version,
            "abi_json": json.dumps(item.output["abi"]),
            "sources_json": json.dumps(
                {
                    "files": {},
                    "sourcesOf": item.address,
                    "storageLayout": item.output.get("storageLayout"),
                    "compilerSettings": item.settings,
                    "ownInstructions": count_instructions(source_map),
                }
            ),
            "match_type": "exact_match",
        }
    if records:
        ingest_verified_contracts(records, ground_truth, db_path, cli_bin, source="recompiled")


def recompile_catalog(
    origin: Path,
    db_path: Path,
    compilers: Sequence[Compiler],
    count: int,
    *,
    seed: int,
    fetch: Callable[[str], Any] | None = None,
    jobs: int = 4,
    rare: bool = False,
    metadata: bool = True,
) -> dict[str, Any]:
    """Fill the dev catalog `db_path` from `count` random contracts of the dev catalog `origin`.

    `fetch` takes an address and returns what Sourcify has for it. A run that is stopped leaves what it
    has finished, a batch at a time.
    """
    conn = sqlite3.connect(f"{origin.resolve().as_uri()}?mode=ro", uri=True)
    try:
        if is_blind(conn):
            # The new catalog would show the contracts of the holdout one by one.
            raise ValueError("a blind holdout cannot be compiled again")
        rows = conn.execute(
            "SELECT min(a.address), gt.compiler_version FROM verified_ground_truth gt "
            "JOIN addresses a USING (codehash) WHERE gt.compiler = 'solc' "
            "GROUP BY gt.codehash ORDER BY gt.codehash"
        ).fetchall()
    finally:
        conn.close()
    compilers = [c for c in compilers if c.name != "vyper"]
    if not compilers:
        raise ValueError("no compiler for Solidity")
    known = [address for address, text in rows if (v := _release(text)) and _line(v, compilers)]
    chosen = random.Random(seed).sample(known, min(count, len(known)))
    cli_bin = find_rust_cli()
    mark_split(db_path, "dev")

    with (
        httpx.Client(timeout=60.0, follow_redirects=True, **LIMITS) as http,
        ThreadPoolExecutor(jobs) as pool,
    ):
        get = fetch or partial(
            fetch_sourcify_contract,
            client=http,
            fields="stdJsonInput,compilation",
            max_retries=7,  # Sourcify limits the rate
            backoff_base=2.0,
        )

        def run(address: str) -> Recompiled | str:
            try:
                given = get(address)
            except httpx.HTTPError:
                return "not_fetched"
            rng = random.Random(f"{seed}:{address}")
            return recompile(address, given, compilers, rng, rare=rare, metadata=metadata)

        outcomes: Counter[str] = Counter()
        recompiled = 0
        done: list[Recompiled] = []
        for outcome in pool.map(run, chosen):
            if isinstance(outcome, str):
                outcomes[outcome] += 1
                continue
            recompiled += 1
            done.append(outcome)
            if len(done) == _BATCH:
                _ingest(done, db_path, cli_bin)
                done.clear()
        _ingest(done, db_path, cli_bin)
    return {
        "chosen": len(chosen),
        "recompiled": recompiled,
        "not_recompiled": dict(sorted(outcomes.items())),
    }
