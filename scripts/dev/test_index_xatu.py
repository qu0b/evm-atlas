#!/usr/bin/env python3
"""Offline tests for scripts/dev/index_xatu.py.

uv run --python 3.14 --with duckdb==2.0.1 --with pycryptodome==3.23.0 scripts/dev/test_index_xatu.py
"""

import importlib.util
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

path = Path(__file__).with_name("index_xatu.py")
spec = importlib.util.spec_from_file_location("index_xatu", path)
xatu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(xatu)

EMPTY = "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
# The hash of the byte 00, which is the whole code of some contracts.
STOP = "0xbc36789e7a1e281436464229828f817d6612f7b477d66591ff96a9e064bcc98a"


def parquet(rows, network_id=1):
    """A file with the columns of Xatu: `(block, index, address, init code, code)`."""
    import duckdb

    def digest(code):
        return "0x" + xatu.keccak256(bytes.fromhex((code or "0x")[2:])).hex()

    connection = duckdb.connect()
    connection.execute(
        """CREATE TABLE t (block_number UINTEGER, transaction_hash BLOB, create_index UINTEGER,
           contract_address BLOB, init_code BLOB, code BLOB, init_code_hash BLOB, code_hash BLOB,
           n_code_bytes UINTEGER, meta_network_id INTEGER)"""
    )
    for block, index, address, init, code in rows:
        # The two hashes are the wrong way round, as in the public files.
        values = [block, b"0x00", index, address.encode(), init.encode(), code and code.encode()]
        values += [digest(code).encode(), digest(init).encode(), len(code or "0x") // 2 - 1]
        values += [network_id]
        connection.execute("INSERT INTO t VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", values)
    with tempfile.TemporaryDirectory() as directory:
        file = Path(directory) / "t.parquet"
        connection.execute(f"COPY t TO '{file}' (FORMAT parquet)")
        return file.read_bytes()


def address(n):
    return f"0x{n:040x}"


class IndexXatu(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)

    def run_script(self, files, *args, network_id=1):
        """Run it with `files` instead of the public ones, and return what it prints."""

        def download(_network, chunk):
            if chunk not in files:
                raise urllib.error.URLError("not found")
            return parquet(files[chunk], network_id)

        shown = io.StringIO()
        argv = ["index_xatu.py", *map(str, args)]
        with mock.patch.object(xatu, "download", download), mock.patch.object(sys, "argv", argv):
            with redirect_stdout(shown):
                xatu.main()
        return shown.getvalue()

    def rows(self, name):
        from compression import zstd

        file = self.dir / name
        text = zstd.open(file, "rt") if name.endswith(".zst") else file.open()
        with text:
            return [json.loads(line) for line in text]

    def test_a_row_has_the_hash_of_the_bytecode(self):
        files = {7000: [(7001, 0, address(1), "0x6000", "0x00")]}
        self.run_script(files, 7000, 7999, self.dir / "staging/indexed/a.ndjson.zst")
        partition = {"kind": "xatu", "network": "mainnet", "partition": "7000"}
        self.assertEqual(
            self.rows("staging/indexed/a.ndjson.zst"),
            [
                {
                    "chain_id": 1,
                    "address": address(1),
                    "codehash": STOP,
                    "block_number": 7001,
                    "bytecode_ref": partition | {"table": "canonical_execution_contracts"},
                }
            ],
        )

    def test_the_chain_is_the_one_of_the_file(self):
        files = {7000: [(7001, 0, address(1), "0x6000", "0x00")]}
        out, codes = self.dir / "a.ndjson", self.dir / "codes.jsonl"
        args = [out, "--network", "holesky", "--codes", codes]
        self.run_script(files, 7000, 7999, *args, network_id=17000)
        [row] = self.rows("a.ndjson")
        self.assertEqual((row["chain_id"], row["bytecode_ref"]["network"]), (17000, "holesky"))
        # `ingest-jsonl` takes a row that names no chain for one of mainnet.
        [code] = self.rows("codes.jsonl")
        self.assertEqual(
            code, {k: row[k] for k in row if k != "bytecode_ref"} | {"bytecode": "0x00"}
        )

    def test_only_contracts_with_code_in_the_range(self):
        files = {
            7000: [
                (7001, 0, address(1), "0x6000", "0x00"),
                (7500, 1, address(3), "0x6000", "0x00"),
                (7500, 0, address(2), "0x6000", "0x01"),
                (7501, 0, address(4), "0x6000", None),
            ],
            8000: [
                (8000, 0, address(5), "0x6000", "0x00"),
                (8001, 0, address(6), "0x6000", "0x02"),
            ],
        }
        codes = self.dir / "codes.jsonl"
        shown = self.run_script(files, 7500, 8000, self.dir / "a.ndjson", "--codes", codes)
        self.assertIn("3 contracts with 2 different bytecodes in blocks 7500 to 8000", shown)
        rows = self.rows("a.ndjson")
        self.assertEqual([row["address"] for row in rows], [address(2), address(3), address(5)])
        self.assertEqual(
            [row["bytecode_ref"]["partition"] for row in rows], ["7000", "7000", "8000"]
        )
        self.assertNotIn(EMPTY, [row["codehash"] for row in rows])
        # Every bytecode once, with the first contract that has it.
        self.assertEqual(
            [(row["address"], row["bytecode"]) for row in self.rows("codes.jsonl")],
            [(address(2), "0x01"), (address(3), "0x00")],
        )

    def test_nothing_is_written_if_a_file_is_missing_or_another_one(self):
        good = [(7001, 0, address(1), "0x6000", "0x00")]
        out, codes = self.dir / "a.ndjson", self.dir / "codes.jsonl"
        for files, error in [
            ({7000: good}, urllib.error.URLError),
            ({7000: good, 8000: [(7002, 0, address(2), "0x6000", "0x00")]}, ValueError),
        ]:
            with self.assertRaises(error):
                self.run_script(files, 7000, 8999, out, "--codes", codes)
            self.assertEqual(list(self.dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
