#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = ["duckdb==2.0.1"]
# ///
"""Print the code that created a contract, with the arguments behind it, from Xatu's public files.

    scripts/dev/creation_code.py 0x1f98431c8ad98523631ae4a59f267346ea31f984 12369621 > creation.hex

The number is the block in which it was created, as in its row of an index segment. No node is
needed, not even for a contract that a factory created. The constructor check takes the result:

    evm-atlas verify-submission --submission submission.json --db data/atlas.db --solc solc \\
        --creation-bytecode @creation.hex
"""

import argparse
import re
import sys
import tempfile

from index_xatu import CHUNK, download


def find_creation_codes(parquet, block, address):
    """Every different code that created a contract at `address` in `block`."""
    import duckdb

    with tempfile.NamedTemporaryFile(suffix=".parquet") as file:
        file.write(parquet)
        file.flush()
        # Without code, the creation failed, or it left an account that has none.
        query = """SELECT DISTINCT init_code::VARCHAR FROM read_parquet(?)
                   WHERE block_number = ? AND contract_address::VARCHAR = ? AND n_code_bytes > 0"""
        return [code for (code,) in duckdb.execute(query, [file.name, block, address]).fetchall()]


def main():
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("address")
    parser.add_argument("block", type=int, help="block in which the contract was created")
    parser.add_argument("--network", default="mainnet")
    args = parser.parse_args()
    address = args.address.lower()
    if not re.fullmatch("0x[0-9a-f]{40}", address):
        parser.error(f"{args.address!r} is no address")

    parquet = download(args.network, args.block - args.block % CHUNK)
    codes = find_creation_codes(parquet, args.block, address)
    if not codes:
        sys.exit(f"no contract was created at {address} in block {args.block}")
    if len(codes) > 1:
        # The table does not say which of them was the last one.
        sys.exit(f"{len(codes)} contracts were created at {address} in block {args.block}")
    print(codes[0])


if __name__ == "__main__":
    main()
