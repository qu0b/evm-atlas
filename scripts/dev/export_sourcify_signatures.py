#!/usr/bin/env python3
"""List the signatures that verified contracts use, for `evm-atlas import-signatures`.

    uv run --with duckdb scripts/dev/export_sourcify_signatures.py --out signatures.txt
    evm-atlas import-signatures signatures.txt --prefer --sigs-db sigs.redb

Sourcify's public Parquet export also has signatures that nobody verified, sent in by users. This
keeps the ones in the ABI of at least `--min-uses` compilations and writes the most used first, so
that the real name wins if two signatures share a selector.

The two tables are about 7 GB. To read them more than once, download them and pass the directory
that has `signatures/` and `compiled_contracts_signatures/` as `--source`.

The export contains most contracts one would use for an evaluation. Leave out those contracts, or
the score only shows that their own names were imported.
"""

import argparse
from pathlib import Path

import duckdb

EXPORT = "s3://sourcify-production-parquet-export/v2"

QUERY = """
COPY (
    SELECT s.signature
    FROM (
        SELECT signature_hash_32 AS hash, count(*) AS uses
        FROM read_parquet($uses)
        GROUP BY hash HAVING uses >= $min_uses
    ) u JOIN read_parquet($signatures) s ON s.signature_hash_32 = u.hash
    ORDER BY u.uses DESC, s.signature
) TO '{out}' (FORMAT csv, HEADER false, QUOTE '', ESCAPE '', DELIMITER '\x01')
"""


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--source", default=EXPORT, help="the export, or a directory with a copy")
    parser.add_argument("--min-uses", type=int, default=2)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    db = duckdb.connect()
    source = args.source.rstrip("/")
    if source.startswith("s3://"):
        db.execute("INSTALL httpfs; LOAD httpfs")
        db.execute(
            "CREATE SECRET (TYPE s3, PROVIDER config, KEY_ID '', SECRET '', "
            "ENDPOINT 'storage.googleapis.com', URL_STYLE 'path')"
        )
    db.execute(
        QUERY.format(out=str(args.out).replace("'", "''")),
        {
            "uses": f"{source}/compiled_contracts_signatures/*.parquet",
            "signatures": f"{source}/signatures/*.parquet",
            "min_uses": args.min_uses,
        },
    )


if __name__ == "__main__":
    main()
