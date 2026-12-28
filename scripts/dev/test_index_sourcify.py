#!/usr/bin/env python3
"""Offline tests for scripts/dev/index_sourcify.py.

uv run --python 3.14 --with duckdb==2.0.1 scripts/dev/test_index_sourcify.py
"""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import index_sourcify as sourcify


def codehash(n):
    return f"0x{n:064x}"


def address(n):
    return f"0x{n:040x}"


class IndexSourcify(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)

    def export(self, name, hashes):
        """A file of the export: `(SHA-256, Keccak-256)` of each code."""
        import duckdb

        db = duckdb.connect()
        db.execute("CREATE TABLE t (code_hash BLOB, code_hash_keccak BLOB, code BLOB)")
        for sha256, keccak in hashes:
            row = [h if h is None else bytes.fromhex(h[2:]) for h in (sha256, keccak)]
            db.execute("INSERT INTO t VALUES (?, ?, '')", row)
        db.execute(f"COPY t TO '{self.dir / name}' (FORMAT parquet)")
        return str(self.dir / name)

    def segment(self, name, rows):
        """An index segment: `(block, address, codehash)` of each contract, or with the chain in front."""
        with sourcify.new_file(str(self.dir / name)) as file:
            for *chain, block, n, code in rows:
                row = {"chain_id": (chain or [1])[0], "address": address(n)}
                row["codehash"] = codehash(code)
                file.write(json.dumps(row | {"block_number": block, "bytecode_ref": {}}) + "\n")
        return str(self.dir / name)

    def run_script(self, out, segments, files):
        with (
            mock.patch.object(sys, "argv", ["index_sourcify.py", str(out), *segments]),
            mock.patch.object(sourcify, "list_files", return_value=files),
            redirect_stdout(io.StringIO()) as said,
        ):
            sourcify.main()
        return said.getvalue()

    def test_each_code_with_a_source_once(self):
        files = [
            # 4 is only there as a SHA-256, and a contract can lack one of its two codes.
            self.export("a.parquet", [(codehash(4), codehash(3)), (codehash(9), None)]),
            self.export("b.parquet", [(codehash(8), codehash(1)), (codehash(7), codehash(6))]),
        ]
        segments = [
            self.segment("x.ndjson", [(12, 1, 1), (11, 3, 1), (13, 5, 2)]),
            self.segment("y.ndjson.zst", [(11, 2, 1), (20, 6, 3), (21, 7, 4), (17000, 5, 8, 1)]),
        ]
        out = self.dir / "refs" / "z.ndjson"
        said = self.run_script(out, segments, files)
        rows = [json.loads(line) for line in out.read_text().splitlines()]
        # The first one with this code, by block and then by address.
        expected = [(1, 2, 1), (1, 6, 3), (17000, 8, 1)]
        self.assertEqual(
            rows,
            [
                {
                    "chain_id": i,
                    "address": address(n),
                    "codehash": codehash(c),
                    "match_type": "match",
                }
                for i, n, c in expected
            ],
        )
        self.assertIn("3 different bytecodes", said)

    def test_a_contract_without_a_known_block_counts(self):
        # Some that a local catalog exports have none.
        files = [self.export("a.parquet", [(None, codehash(1)), (None, codehash(2))])]
        rows = [(None, 9, 1), (None, 7, 1), (None, 1, 2), (5, 3, 2)]
        out = self.dir / "z.ndjson"
        self.run_script(out, [self.segment("x.ndjson", rows)], files)
        rows = [json.loads(line) for line in out.read_text().splitlines()]
        self.assertEqual([row["address"] for row in rows], [address(7), address(3)])

    def test_the_listing_has_several_pages(self):
        def page(names, marker):
            keys = "".join(f"<Key>v2/code/{name}</Key>" for name in names)
            more = f"<IsTruncated>true</IsTruncated><NextMarker>{marker}</NextMarker>"
            return io.BytesIO((keys + (more if marker else "")).encode())

        pages = [page(["a.parquet"], "v2/code/a.parquet"), page(["b.parquet", "c.txt"], "")]
        with mock.patch("urllib.request.urlopen", side_effect=pages) as urlopen:
            files = sourcify.list_files()
        self.assertEqual([file.rpartition("/")[2] for file in files], ["a.parquet", "b.parquet"])
        self.assertIn("marker=v2%2Fcode%2Fa.parquet", urlopen.call_args_list[1].args[0])

    def test_no_files_do_not_mean_that_nothing_has_a_source(self):
        with (
            mock.patch("urllib.request.urlopen", return_value=io.BytesIO(b"<ListBucketResult/>")),
            self.assertRaisesRegex(ValueError, "no files"),
        ):
            sourcify.list_files()


if __name__ == "__main__":
    unittest.main()
