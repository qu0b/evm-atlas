#!/usr/bin/env python3
"""Offline tests for scripts/dev/creation_code.py.

uv run --python 3.14 --with duckdb==2.0.1 --with pycryptodome==3.23.0 scripts/dev/test_creation_code.py
"""

import io
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import creation_code
from test_index_xatu import address, parquet

ONE = address(0xAB)


class CreationCode(unittest.TestCase):
    def run_script(self, *args, rows):
        """Run it on the file for block 7000. Returns what it prints, or how it ends."""

        def download(network, chunk):
            self.assertEqual((network, chunk), ("mainnet", 7000))
            return parquet(rows)

        shown, argv = io.StringIO(), ["creation_code.py", *map(str, args)]
        with (
            mock.patch.object(creation_code, "download", download),
            mock.patch.object(sys, "argv", argv),
            redirect_stdout(shown),
            redirect_stderr(io.StringIO()),
        ):
            try:
                creation_code.main()
            except SystemExit as end:
                self.assertEqual(shown.getvalue(), "")
                return end.code
        return shown.getvalue()

    def test_the_code_of_this_contract_in_this_block(self):
        rows = [
            (7001, 0, address(0xAA), "0x6002", "0x00"),
            (7001, 1, ONE, "0x60016000", "0x00"),
            (7001, 2, address(0xAC), "0x6005", "0x00"),
            # Destroyed and created again with other code, and a creation that failed.
            (7002, 0, ONE, "0x6003", "0x01"),
            (7003, 0, ONE, "0x6004", None),
        ]
        self.assertEqual(self.run_script(ONE, 7001, rows=rows), "0x60016000\n")
        self.assertEqual(self.run_script(ONE, 7002, rows=rows), "0x6003\n")
        # Addresses often have capital letters as a checksum.
        shown = self.run_script(ONE.replace("ab", "Ab"), 7001, rows=rows)
        self.assertEqual(shown, "0x60016000\n")
        for block in (7000, 7003):
            end = self.run_script(ONE, block, rows=rows)
            self.assertEqual(end, f"no contract was created at {ONE} in block {block}")

    def test_two_contracts_at_one_address_in_one_block(self):
        rows = [(7001, 0, ONE, "0x6001", "0x00"), (7001, 1, ONE, "0x6001", "0x01")]
        self.assertEqual(self.run_script(ONE, 7001, rows=rows), "0x6001\n")
        rows.append((7001, 2, ONE, "0x6002", "0x00"))
        end = self.run_script(ONE, 7001, rows=rows)
        self.assertEqual(end, f"2 contracts were created at {ONE} in block 7001")

    def test_other_text_is_no_address(self):
        for text in ("0x1234", ONE + "00", ONE[2:], "0x" + "zz" * 20):
            self.assertEqual(self.run_script(text, 7001, rows=[]), 2, text)


if __name__ == "__main__":
    unittest.main()
