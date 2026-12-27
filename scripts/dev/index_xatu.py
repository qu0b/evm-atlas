#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.14"
# dependencies = ["duckdb==2.0.1", "pycryptodome==3.23.0"]
# ///
"""List the contracts that were created in a range of blocks, from Xatu's public files.

    scripts/dev/index_xatu.py 18000000 18099999 staging/indexed/18000000-18099999.ndjson.zst

writes a segment for `evm-atlas dataset promote`, with one row for each contract. No RPC node is
needed. `--codes FILE` also writes each different bytecode once, for `evm-atlas ingest-jsonl`.

The hash of the code is computed here and not taken from the table: Xatu's `code_hash` is the hash of
the code that CREATED the contract, and the one of its bytecode is called `init_code_hash`.
"""

import argparse
import concurrent.futures
import contextlib
import json
import os
import tempfile
import urllib.request

FILES = "https://data.ethpandaops.io/xatu/{network}/databases/default/{table}/1000/{chunk}.parquet"
TABLE = "canonical_execution_contracts"
CHUNK = 1000  # blocks in one file


def download(network, chunk):
    """One file. A missing one is an error: its contracts would be missing without a word."""
    url = FILES.format(network=network, table=TABLE, chunk=chunk)
    # The server refuses the name that Python sends by default.
    request = urllib.request.Request(url, headers={"User-Agent": "parquet-download"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def read_contracts(parquet):
    """`(block, address, code)` of every contract in a file, always in the same order."""
    import duckdb

    with tempfile.NamedTemporaryFile(suffix=".parquet") as file:
        file.write(parquet)
        file.flush()
        # Without code, the creation failed, or it left an account that has none.
        query = """SELECT block_number, contract_address::VARCHAR, code::VARCHAR
                   FROM read_parquet(?) WHERE n_code_bytes > 0
                   ORDER BY block_number, transaction_hash, create_index"""
        return duckdb.execute(query, [file.name]).fetchall()


def index_rows(contracts, first, last, chain_id, network, chunk):
    """`(row, code)` of every contract that was created in the blocks `first` to `last`."""
    hashes = {}
    for block, address, code in contracts:
        if not chunk <= block < chunk + CHUNK:
            raise ValueError(f"the file for block {chunk} has a contract of block {block}")
        if not first <= block <= last:
            continue
        if code not in hashes:
            hashes[code] = "0x" + keccak256(bytes.fromhex(code.removeprefix("0x"))).hex()
        source = {"kind": "xatu", "network": network, "table": TABLE, "partition": str(chunk)}
        row = {
            "chain_id": chain_id,
            "address": address,
            "codehash": hashes[code],
            "block_number": block,
            "bytecode_ref": source,
        }
        yield row, code


def keccak256(data):
    from Crypto.Hash import keccak

    return keccak.new(digest_bits=256, data=data).digest()


@contextlib.contextmanager
def new_file(path):
    """A file, compressed if it is called `.zst`, that only gets its name when it is complete."""
    from compression import zstd

    partial = f"{path}.partial"
    os.makedirs(os.path.dirname(partial) or ".", exist_ok=True)
    try:
        with (zstd.open if path.endswith(".zst") else open)(partial, "wt") as file:
            yield file
        os.replace(partial, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.remove(partial)


def main():
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("first", type=int, help="first block")
    parser.add_argument("last", type=int, help="last block")
    parser.add_argument("out", help="segment to write, .ndjson or .ndjson.zst")
    parser.add_argument("--codes", help="also write every bytecode once, for `ingest-jsonl`")
    parser.add_argument("--network", default="mainnet")
    parser.add_argument("--chain-id", type=int, default=1)
    args = parser.parse_args()
    if not 0 <= args.first <= args.last:
        parser.error("the first block must not be after the last one")

    chunks = range(args.first - args.first % CHUNK, args.last + 1, CHUNK)
    count, codes = 0, set()
    with (
        concurrent.futures.ThreadPoolExecutor(8) as pool,
        new_file(args.out) as out,
        new_file(args.codes) if args.codes else contextlib.nullcontext() as codes_out,
    ):
        files = pool.map(lambda chunk: download(args.network, chunk), chunks, buffersize=16)
        for chunk, parquet in zip(chunks, files, strict=True):
            contracts = read_contracts(parquet)
            for row, code in index_rows(
                contracts, args.first, args.last, args.chain_id, args.network, chunk
            ):
                out.write(json.dumps(row, separators=(",", ":")) + "\n")
                count += 1
                if row["codehash"] not in codes:
                    codes.add(row["codehash"])
                    if codes_out:
                        new = {k: row[k] for k in ("address", "block_number", "codehash")}
                        codes_out.write(json.dumps(new | {"bytecode": code}) + "\n")
    print(
        f"{count} contracts with {len(codes)} different bytecodes in blocks {args.first} to {args.last}"
    )


if __name__ == "__main__":
    main()
