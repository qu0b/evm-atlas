"""The compiler inputs of all contracts in a catalog, from Sourcify's public Parquet export.

Layouts, labels, and sources of real contracts need what their authors compiled. Sourcify's API is for
single lookups and refuses to serve whole catalogs, so `fetch-sources` reads the export once and keeps the
inputs in a file of their own: SQLite, with each source stored once, however many contracts share it.
The file belongs to the split of its catalog. What a run could not find, the next one looks for again.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Collection, Iterator, Mapping
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Protocol

import zstandard

from .split import catalog_split, mark_split

MOST_ADDRESSES = 3  # of one contract, in the order in which the commands try them
# The export has names in lower case. Compilers do not take those.
_LANGUAGES = {"solidity": "Solidity", "vyper": "Vyper", "yul": "Yul", "fe": "Fe"}


@dataclass(frozen=True)
class Compilation:
    id: str
    compiler: str
    version: str
    language: str
    name: str
    full_name: str
    settings: dict[str, Any]


class SourceExport(Protocol):
    def compilations(self, wanted: Mapping[str, tuple[str, str]]) -> dict[str, Compilation]: ...

    def paths(self, compilations: Collection[str]) -> dict[str, dict[str, bytes]]: ...

    def texts(self, hashes: Collection[bytes]) -> Iterator[list[tuple[bytes, str]]]: ...


def source_addresses(conn: sqlite3.Connection) -> dict[str, list[str]]:
    """Where Sourcify may have the sources of each contract, by codehash."""
    addresses: dict[str, list[str]] = {}
    for codehash, address in conn.execute(
        "SELECT codehash, address FROM addresses ORDER BY address"
    ):
        addresses.setdefault(codehash, []).append(address)
    # Code from `recompile-catalog` is at no address. Its sources are those of another contract.
    for codehash, address in conn.execute(
        "SELECT codehash, json_extract(sources_json, '$.sourcesOf') FROM verified_ground_truth "
        "WHERE json_valid(sources_json)"
    ):
        if address:
            addresses[codehash] = [address]
    return {codehash: found[:MOST_ADDRESSES] for codehash, found in addresses.items()}


def fetch_sources(
    db_path: Path,
    archive: Path,
    export: SourceExport,
    *,
    progress: Callable[[str], None] = lambda _: None,
) -> dict[str, int]:
    """Add the inputs of the contracts in `db_path` that `archive` does not have. Returns totals only."""
    conn = sqlite3.connect(db_path)
    try:
        split = catalog_split(conn) or "dev"
        places = source_addresses(conn)
        contracts = {
            codehash: (name, version)
            for codehash, name, version in conn.execute(
                "SELECT codehash, contract_name, compiler_version FROM verified_ground_truth"
            )
        }
    finally:
        conn.close()
    mark_split(archive, split)
    conn = sqlite3.connect(archive)
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS sources (hash BLOB PRIMARY KEY, text_zstd BLOB)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS inputs (address TEXT PRIMARY KEY, input_json TEXT)"
        )
        known = {address for (address,) in conn.execute("SELECT address FROM inputs")}
        wanted = {a: contracts[c] for c in contracts for a in places.get(c, ()) if a not in known}
        progress(f"{len(contracts)} contracts, {len(wanted)} addresses to look for")
        found = export.compilations(wanted) if wanted else {}
        paths = export.paths({c.id for c in found.values()}) if found else {}
        stored = {source for (source,) in conn.execute("SELECT hash FROM sources")}
        missing = {source for files in paths.values() for source in files.values()} - stored
        progress(f"{len(found)} compilations, {len(missing)} sources to read")
        compressor = zstandard.ZstdCompressor()
        for batch in export.texts(missing) if missing else ():
            texts = [(source, text.encode()) for source, text in batch]
            texts = [(source, text) for source, text in texts if sha256(text).digest() == source]
            with conn:
                conn.executemany(
                    "INSERT OR IGNORE INTO sources VALUES (?, ?)",
                    [(source, compressor.compress(text)) for source, text in texts],
                )
            stored.update(source for source, _ in texts)
            progress(f"{len(missing - stored)} sources left")
        # Without one of its files a contract compiles to something else or not at all.
        whole = {
            address: compilation
            for address, compilation in found.items()
            if (files := paths.get(compilation.id)) and stored.issuperset(files.values())
        }
        with conn:
            conn.executemany(
                "INSERT INTO inputs VALUES (?, ?)",
                [(a, json.dumps(_stored_input(c, paths[c.id]))) for a, c in whole.items()],
            )
    finally:
        conn.close()
    known |= whole.keys()
    return {
        "contracts": len(contracts),
        "with_sources": sum(not known.isdisjoint(places.get(c, ())) for c in contracts),
        "added": len(whole),
        "incomplete": len(found) - len(whole),
        "not_in_export": len(wanted) - len(found),
    }


def _stored_input(compilation: Compilation, files: Mapping[str, bytes]) -> dict[str, Any]:
    language = _LANGUAGES.get(compilation.language, compilation.language)
    return {
        "compilation": {
            "language": language,
            "compiler": compilation.compiler,
            "compilerVersion": compilation.version,
            "compilerSettings": compilation.settings,
            "name": compilation.name,
            "fullyQualifiedName": compilation.full_name,
        },
        "language": language,
        "settings": compilation.settings,
        "paths": {path: source.hex() for path, source in sorted(files.items())},
    }


def read_input(archive: Path, address: str) -> dict[str, Any] | None:
    """What Sourcify's API answers for an address, as far as this repository asks for it."""
    # Each call has its own connection, because the commands ask from several threads.
    conn = sqlite3.connect(f"{archive.resolve().as_uri()}?mode=ro", uri=True)
    try:
        row = conn.execute(
            "SELECT input_json FROM inputs WHERE address = ?", (address.lower(),)
        ).fetchone()
        if row is None:
            return None
        stored = json.loads(row[0])
        sources = {}
        for path, source in stored["paths"].items():
            (text,) = conn.execute(
                "SELECT text_zstd FROM sources WHERE hash = ?", (bytes.fromhex(source),)
            ).fetchone()
            sources[path] = {"content": zstandard.ZstdDecompressor().decompress(text).decode()}
    finally:
        conn.close()
    request = {"language": stored["language"], "sources": sources, "settings": stored["settings"]}
    return {"stdJsonInput": request, "compilation": stored["compilation"], "sources": sources}
