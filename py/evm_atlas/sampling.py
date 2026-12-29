"""Stratified random sampling of verified mainnet contracts into a dev or blind holdout catalog.

Contracts come from Sourcify's public Parquet export. Its per-contract API is not for bulk
collection, so nothing here calls it.
"""

from __future__ import annotations

import json
import random
import sqlite3
import tempfile
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .code_truth import count_instructions
from .compiler_inputs import Compilation
from .eval_loop import VIA_IR_SQL, compiler_stratum
from .proxy_truth import find_proxies
from .rpc import ArchiveRpcClient
from .sourcify import find_rust_cli, ingest_verified_contracts
from .split import (
    Fingerprints,
    catalog_fingerprints,
    fetch_codes,
    golden_fingerprints,
    interface_fingerprint,
    mark_split,
)
from .storage_truth import declared_variables

EXPORT_URL = "s3://sourcify-production-parquet-export/v2"
# Candidates kept per compiler release and pipeline. The common ones have hundreds of thousands.
MOST_CANDIDATES = 5000
# Files of the export whose sources are in memory together, about 15 MB each and several times that unpacked.
FILES_AT_ONCE = 40
DEFAULT_QUOTAS: dict[str, int] = {
    "solidity 0.1": 8,
    "solidity 0.2": 8,
    "solidity 0.3": 8,
    "solidity 0.4": 35,
    "solidity 0.5": 25,
    "solidity 0.6": 25,
    "solidity 0.7": 20,
    "solidity 0.8": 60,
    "solidity 0.8 via-ir": 35,
    "solidity 0.9": 5,
    "solar 0.8": 5,
    "vyper 0.1": 5,
    "vyper 0.2": 12,
    "vyper 0.3": 20,
    "vyper 0.4": 12,
}
# Few verified contracts are proxies and most of those are clones, so smaller quotas are realistic.
PROXY_QUOTAS: dict[str, int] = {
    "solidity 0.4": 5,
    "solidity 0.5": 5,
    "solidity 0.6": 5,
    "solidity 0.7": 5,
    "solidity 0.8": 15,
}


@dataclass(frozen=True)
class Candidate:
    compilation_id: str
    address: str
    block_number: int | None
    exact_match: bool
    compiler: str
    version: str
    via_ir: bool
    # Where the export stores the compilation, so its ABI can be read without a table scan.
    created_at: str
    file: str

    @property
    def stratum(self) -> str:
        return compiler_stratum(self.version, self.compiler, self.via_ir)


@dataclass(frozen=True)
class Details:
    name: str
    abi: list[dict[str, Any]]
    settings: dict[str, Any]
    storage_layout: dict[str, Any] | None = None
    source_map: str | None = None


class ContractSource(Protocol):
    def candidates(self, rng: random.Random) -> list[Candidate]: ...

    def details(self, candidates: list[Candidate]) -> dict[str, Details]: ...


class SourcifyExport:
    """Reads the Parquet export in place with DuckDB (an optional dependency)."""

    def __init__(self, url: str = EXPORT_URL, ranges: int | None = None) -> None:
        try:
            import duckdb
        except ImportError as exc:
            raise RuntimeError(
                "sampling needs DuckDB: run `uv run --with duckdb evm-atlas-py sample-catalog ...`"
            ) from exc
        self.url = url.rstrip("/")
        self.ranges = ranges
        self._db = duckdb.connect()
        self._db.execute("SET enable_progress_bar = false")
        # It would take most of the machine's memory to keep files that are read once.
        self._db.execute("SET enable_external_file_cache = false")
        self._db.execute("SET memory_limit = '3GB'")
        # What does not fit goes to the current directory otherwise, so into a checkout, and stays if the run is killed.
        self._spill = tempfile.TemporaryDirectory(prefix="evm-atlas-")
        self._db.execute("SET temp_directory = " + "'" + self._spill.name.replace("'", "''") + "'")
        if self.url.startswith("s3://"):
            self._db.execute("INSTALL httpfs; LOAD httpfs")
            self._db.execute(
                "CREATE SECRET sourcify (TYPE s3, PROVIDER config, KEY_ID '', SECRET '', "
                "ENDPOINT 'storage.googleapis.com', URL_STYLE 'path')"
            )

    def _files(self, table: str) -> dict[str, str]:
        """Map each row range of a table, such as `0_1000000`, to its file."""
        found = self._db.execute(
            "SELECT file FROM glob(?)", [f"{self.url}/{table}/*.parquet"]
        ).fetchall()
        return {
            f.rsplit("/", 1)[1].removeprefix(f"{table}_").removesuffix(".parquet"): f
            for (f,) in found
        }

    def candidates(self, rng: random.Random) -> list[Candidate]:
        """Return random mainnet runtime matches of every stratum, one per compilation.

        Without `ranges` they come from the whole export. Contracts of old and new compilers are in a few
        row ranges only, so a choice of ranges mostly has none of them.

        Deployments and verifications are written together, so equal row ranges of the two
        tables cover the same contracts; the few that straddle a boundary are dropped.
        """
        verified, deployed = self._files("verified_contracts"), self._files("contract_deployments")
        shared = sorted(verified.keys() & deployed.keys())
        chosen = rng.sample(shared, min(self.ranges or len(shared), len(shared)))
        rows = self._db.execute(
            """
            WITH mainnet AS (
                SELECT v.compilation_id AS id, min(d.address) AS address,
                       arg_min(d.block_number, d.address) AS block_number,
                       arg_min(coalesce(v.runtime_metadata_match, false), d.address) AS exact
                FROM read_parquet($verified) v
                JOIN read_parquet($deployed) d ON d.id = v.deployment_id
                WHERE d.chain_id = 1 AND v.runtime_match
                GROUP BY 1
            ), compiled AS (
                SELECT id, compiler, version, created_at, filename,
                       coalesce(compiler_settings->>'$.viaIR' = 'true', false) AS via_ir
                FROM read_parquet($compiled, filename = true)
            )
            SELECT c.id, lower(hex(m.address)), m.block_number, m.exact, c.compiler, c.version, c.via_ir,
                   c.created_at::VARCHAR, c.filename
            FROM compiled c JOIN mainnet m ON m.id = c.id
            QUALIFY row_number() OVER (
                PARTITION BY c.compiler, regexp_extract(c.version, '[0-9]+[.][0-9]+'), c.via_ir
                ORDER BY md5(c.id || $salt)
            ) <= $most
            ORDER BY c.id
            """,
            {
                "verified": [verified[r] for r in chosen],
                "deployed": [deployed[r] for r in chosen],
                "compiled": sorted(self._files("compiled_contracts").values()),
                "salt": str(rng.getrandbits(64)),
                "most": MOST_CANDIDATES,
            },
        ).fetchall()
        return [Candidate(row[0], f"0x{row[1]}", *row[2:]) for row in rows]

    def details(self, candidates: list[Candidate]) -> dict[str, Details]:
        """Read names and what the compiler said; rows without an ABI are omitted."""
        if not candidates:
            return {}
        # The timestamps let DuckDB skip row groups: the artifacts column is ~40 GB overall.
        rows = self._db.execute(
            """
            SELECT id, name, compilation_artifacts->'$.abi', compiler_settings,
                   compilation_artifacts->'$.storageLayout', runtime_code_artifacts->'$.sourceMap'
            FROM read_parquet($files)
            WHERE created_at IN (SELECT unnest($created)::TIMESTAMP_NS) AND id IN (SELECT unnest($ids))
            """,
            {
                "files": sorted({c.file for c in candidates}),
                "created": [c.created_at for c in candidates],
                "ids": [c.compilation_id for c in candidates],
            },
        ).fetchall()
        result: dict[str, Details] = {}
        for compilation_id, name, *columns in rows:
            abi, settings, layout, source_map = (json.loads(column or "null") for column in columns)
            if isinstance(name, str) and isinstance(abi, list):
                settings = settings if isinstance(settings, dict) else {}
                result[compilation_id] = Details(name, abi, settings, layout, source_map)
        return result

    def compilations(self, wanted: Mapping[str, tuple[str, str]]) -> dict[str, Compilation]:
        """What was compiled for each mainnet address.

        An address can have several verified compilations. `wanted` says which contract name and compiler
        version the caller knows it by; that one comes first. Then its code counts, and then its metadata.
        Some Vyper contracts are verified by their creation code only.
        """
        rows = self._db.execute(
            """
            WITH wanted AS (
                SELECT unnest($addresses) AS address, unnest($names) AS name, unnest($versions) AS version
            ), deployed AS (
                SELECT d.id, w.* FROM read_parquet($deployed) d JOIN wanted w USING (address)
                WHERE d.chain_id = 1
            ), verified AS (
                SELECT d.address, d.name, d.version, v.compilation_id AS id, v.runtime_match,
                       coalesce(v.runtime_metadata_match, false) AS exact
                FROM read_parquet($verified) v JOIN deployed d ON d.id = v.deployment_id
            )
            SELECT lower(hex(v.address)), c.id, c.compiler, c.version, c.language, c.name,
                   c.fully_qualified_name, c.compiler_settings
            FROM read_parquet($compiled) c JOIN verified v USING (id)
            QUALIFY row_number() OVER (
                PARTITION BY v.address
                ORDER BY coalesce(c.name = v.name AND c.version = v.version, false) DESC,
                         v.runtime_match DESC, v.exact DESC, c.id
            ) = 1
            """,
            {
                "addresses": [bytes.fromhex(address[2:]) for address in wanted],
                "names": [name for name, _ in wanted.values()],
                "versions": [version for _, version in wanted.values()],
                "deployed": sorted(self._files("contract_deployments").values()),
                "verified": sorted(self._files("verified_contracts").values()),
                "compiled": sorted(self._files("compiled_contracts").values()),
            },
        ).fetchall()
        return {
            f"0x{address}": Compilation(*row, json.loads(settings or "null") or {})
            for address, *row, settings in rows
        }

    def paths(self, compilations: Collection[str]) -> dict[str, dict[str, bytes]]:
        """The sha256 of each source file, by compilation and path."""
        rows = self._db.execute(
            "SELECT compilation_id, path, source_hash FROM read_parquet($files) "
            "WHERE compilation_id IN (SELECT unnest($ids))",
            {
                "files": sorted(self._files("compiled_contracts_sources").values()),
                "ids": list(compilations),
            },
        ).fetchall()
        result: dict[str, dict[str, bytes]] = {}
        for compilation, path, source in rows:
            result.setdefault(compilation, {})[path] = source
        return result

    def texts(self, hashes: Collection[bytes]) -> Iterator[list[tuple[bytes, str]]]:
        """Read sources by their sha256, a few files of the export at a time."""
        wanted = list(hashes)
        # The texts are 10 GB overall, their hashes 0.3 GB. So look first which files have one of them.
        rows = self._db.execute(
            "SELECT DISTINCT filename FROM read_parquet($files, filename = true) "
            "WHERE source_hash IN (SELECT unnest($wanted))",
            {"files": sorted(self._files("sources").values()), "wanted": wanted},
        ).fetchall()
        files = sorted(file for (file,) in rows)
        for start in range(0, len(files), FILES_AT_ONCE):
            yield self._db.execute(
                "SELECT source_hash, content FROM read_parquet($files) "
                "WHERE source_hash IN (SELECT unnest($wanted))",
                {"files": files[start : start + FILES_AT_ONCE], "wanted": wanted},
            ).fetchall()


def stratum_counts(db_path: Path) -> Counter[str]:
    conn = sqlite3.connect(db_path)
    try:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'verified_ground_truth'"
        ).fetchone()
        if exists is None:
            return Counter()
        rows = conn.execute(
            f"SELECT gt.compiler_version, gt.compiler, {VIA_IR_SQL} FROM verified_ground_truth gt"
        ).fetchall()
    finally:
        conn.close()
    return Counter(compiler_stratum(*row) for row in rows)


def sample_catalog(
    db_path: Path,
    split: str,
    quotas: Mapping[str, int],
    exclude_dbs: list[Path],
    golden_dir: Path,
    *,
    source: ContractSource,
    rpc: ArchiveRpcClient,
    proxies_only: bool = False,
    seed: int | None = None,
    progress: Callable[[str], None] = lambda _: None,
) -> dict[str, Any]:
    """Fill per-stratum quotas with randomly ordered candidates from `source`.

    Contracts sharing a codehash, opcode skeleton, or name+ABI with the excluded catalogs, the
    golden corpus, or anything already sampled are rejected, and so are contracts that do not
    behave as a proxy if `proxies_only` is set. Progress and the returned stats
    contain counts only. `seed` is for tests: publishing the seed of a holdout would publish
    the holdout.
    """
    cli_bin = find_rust_cli()
    seen = golden_fingerprints(golden_dir)
    for path in exclude_dbs:
        seen.update(catalog_fingerprints(path))
    mark_split(db_path, split)
    seen.update(catalog_fingerprints(db_path))

    counts = stratum_counts(db_path)
    stats: Counter[str] = Counter()
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    queues: dict[str, list[Candidate]] = {stratum: [] for stratum in quotas}
    unasked: Counter[str] = Counter()
    for candidate in source.candidates(rng):
        if (stratum := candidate.stratum) in queues:
            queues[stratum].append(candidate)
        else:
            unasked[stratum] += 1
    for queue in queues.values():
        rng.shuffle(queue)
    progress(f"pool: { {stratum: len(queue) for stratum, queue in queues.items()} }")

    while True:
        missing = {s: quota - counts[s] for s, quota in quotas.items() if counts[s] < quota}
        batch: list[Candidate] = []
        for stratum, wanted in missing.items():
            # Take spares: many candidates turn out to be clones, and few are proxies.
            size = (20 if proxies_only else 2) * wanted
            batch += queues[stratum][:size]
            del queues[stratum][:size]
        if not batch:
            break
        progress(f"still needed: {missing}")
        stats["candidates"] += len(batch)

        codes = fetch_codes(rpc, [c.address for c in batch])
        fresh: list[Candidate] = []
        batch_seen = Fingerprints()
        for candidate in batch:
            code = codes[candidate.address]
            if not code:
                stats["no_code"] += 1
            elif seen.has_codehash(code) or batch_seen.has_codehash(code):
                stats["duplicate_codehash"] += 1
            elif seen.has_code(code) or batch_seen.has_code(code):
                stats["duplicate_skeleton"] += 1
            else:
                batch_seen.add(code)
                fresh.append(candidate)

        if proxies_only:
            proxies = find_proxies(rpc, {c.address: codes[c.address] for c in fresh})
            stats["not_proxy"] += len(fresh) - len(proxies)
            fresh = [c for c in fresh if c.address in proxies]

        details = source.details(fresh)
        rows: list[dict[str, Any]] = []
        ground_truth: dict[str, dict[str, Any]] = {}
        for candidate in fresh:
            info = details.get(candidate.compilation_id)
            if info is None:
                stats["no_ground_truth"] += 1
                continue
            if counts[candidate.stratum] >= quotas[candidate.stratum]:
                stats["spare"] += 1
                continue
            if interface_fingerprint(info.name, info.abi) in seen.interfaces:
                stats["duplicate_interface"] += 1
                continue
            code = codes[candidate.address]
            rows.append(
                {
                    "address": candidate.address,
                    "bytecode": "0x" + code.hex(),
                    "block_number": candidate.block_number,
                }
            )
            ground_truth[candidate.address] = {
                "source_provider": "sourcify_export",
                "contract_name": info.name,
                "compiler": candidate.compiler,
                "compiler_version": candidate.version,
                "abi_json": json.dumps(info.abi),
                "sources_json": json.dumps(
                    {
                        "files": {},
                        "storageLayout": info.storage_layout,
                        "compilerSettings": info.settings,
                        "ownInstructions": count_instructions(info.source_map)
                        if candidate.compiler == "solc"
                        else None,
                    }
                ),
                "match_type": "exact_match" if candidate.exact_match else "match",
            }
            seen.add(code, info.name, info.abi)
            counts[candidate.stratum] += 1
            # Old releases of solc print none, and Vyper has another format. No score of storage has these contracts
            # until `refine-layouts` has made one.
            stats["without_layout"] += declared_variables(info.storage_layout) is None
        if rows:
            ingest_verified_contracts(rows, ground_truth, db_path, cli_bin)
            stats["ingested"] += len(rows)

    return {
        "split": split,
        "complete": all(counts[stratum] >= quota for stratum, quota in quotas.items()),
        "strata": {stratum: counts[stratum] for stratum in sorted(counts)},
        # Candidates of strata without a quota. A compiler that no quota names is never measured, and no score
        # can show that.
        "without_quota": dict(sorted(unasked.items())),
        "stats": dict(sorted(stats.items())),
    }


def check_split(db_path: Path, against: list[Path], golden_dir: Path) -> dict[str, Any]:
    """Count contracts shared between `db_path` and each other catalog and the golden corpus.

    Neither SQLite nor the compressed code has a checksum, so `damaged` counts the contracts in `db_path`
    whose code does not have their codehash. Scores of such a catalog are about other code.
    """
    prints = catalog_fingerprints(db_path)
    others: list[tuple[str, Fingerprints]] = [("golden", golden_fingerprints(golden_dir))]
    others += [(f"catalog {n}", catalog_fingerprints(p)) for n, p in enumerate(against, 1)]
    overlaps = {label: prints.overlap(other) for label, other in others}
    return {
        "contracts": len(prints.codehashes),
        "damaged": prints.damaged,
        "disjoint": not any(any(overlap.values()) for overlap in overlaps.values()),
        "overlaps": overlaps,
    }
