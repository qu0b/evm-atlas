#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = ["duckdb==2.0.1"]
# ///
"""List which contracts of index segments have a source, from Sourcify's public export.

    scripts/dev/index_sourcify.py staging/sourcify-refs/18000000-18099999.ndjson.zst \\
        segments/indexed/18000000-18099999.ndjson.zst

writes a segment for `evm-atlas dataset promote`, with one row for each different bytecode that
Sourcify has a source for, on any chain. The address is the first one in the index with this code.
Sourcify adds to its export once a day, so a later run can find more.

Only the column with the hashes is read: about 1.5 GB of the 42 GB that the table has.
"""

import argparse
import json
import re
import urllib.parse
import urllib.request

from index_xatu import new_file

EXPORT = "https://export.sourcify.dev/"
TABLE = "v2/code/"


def list_files():
    """The addresses of all files of the table. The server names up to 1,000 in one answer."""
    files, marker = [], ""
    while True:
        query = urllib.parse.urlencode({"prefix": TABLE, "marker": marker})
        with urllib.request.urlopen(f"{EXPORT}?{query}", timeout=60) as response:
            answer = response.read().decode()
        names = re.findall(rf"<Key>({TABLE}[\w.-]+\.parquet)</Key>", answer)
        files += [EXPORT + name for name in names]
        if "<IsTruncated>true</IsTruncated>" not in answer:
            break
        marker = re.search("<NextMarker>([^<]+)</NextMarker>", answer)[1]
    if not files:
        raise ValueError(f"no files below {EXPORT}{TABLE}, so nothing is known about any contract")
    return files


def read_refs(segments, files):
    """`(chain id, address, codehash)` of each code in `segments` that is in `files`, by codehash."""
    import duckdb

    db = duckdb.connect()
    if any(file.startswith("https:") for file in files):
        db.execute("INSTALL httpfs")
        db.execute("LOAD httpfs")
    db.execute(
        """CREATE TABLE codes AS
           SELECT chain_id, codehash, arg_min(address, (block_number, address)) AS address
           FROM read_json(?, format = 'newline_delimited', columns = {
               chain_id: 'UBIGINT', address: 'VARCHAR', codehash: 'VARCHAR', block_number: 'UBIGINT'})
           GROUP BY chain_id, codehash""",
        [segments],
    )
    # Not `code_hash`, which is a SHA-256.
    return db.execute(
        """SELECT chain_id, address, codehash FROM codes
           WHERE unhex(substr(codehash, 3)) IN (SELECT code_hash_keccak FROM read_parquet(?))
           ORDER BY chain_id, codehash""",
        [files],
    ).fetchall()


def main():
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("out", help="segment to write, .ndjson or .ndjson.zst")
    parser.add_argument("segments", nargs="+", help="index segments, as index_xatu.py writes them")
    args = parser.parse_args()

    refs = read_refs(args.segments, list_files())
    with new_file(args.out) as out:
        for chain_id, address, codehash in refs:
            # The export says more about how well a source fits, in tables that this does not read.
            row = {"chain_id": chain_id, "address": address, "codehash": codehash}
            out.write(json.dumps(row | {"match_type": "match"}, separators=(",", ":")) + "\n")
    print(f"{len(refs)} different bytecodes have a source")


if __name__ == "__main__":
    main()
