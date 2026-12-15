import json
import tempfile
import unittest
from pathlib import Path

import validate


class CatalogTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = root / "addresses" / "sample.toml"
        self.path.parent.mkdir()
        self.valid = (
            'id="addresses/sample"\nkind="idiom"\nstatus="observed"\n'
            'description="Example"\nbytecode="0x00"\n'
        )

    def test_entries(self):
        for bad in [
            self.valid.replace("sample", "other"),
            self.valid + "extra=true",
            self.valid.replace("observed", "pending"),
            self.valid.replace("idiom", "unknown"),
            self.valid.replace("0x00", "0x0"),
            self.valid.replace("bytecode", "codehash"),
            self.valid.replace('kind="idiom"', ""),
            self.valid.ljust(32769),
        ]:
            self.path.write_text(bad)
            with self.assertRaises(ValueError):
                validate.entry(self.path)
        self.path.write_text(self.valid.ljust(32768))
        self.assertEqual(validate.entry(self.path)["bytecode"], "0x00")
        self.path.write_text(
            self.valid.replace('bytecode="0x00"', 'codehash="0x' + "a" * 64 + '"')
        )
        self.assertIn("codehash", validate.entry(self.path))

    def test_segments(self):
        path = self.path.with_suffix(".json")
        a, b, c = [f"0x{i:040x}" for i in range(3)]
        first = {"first": a, "last": b, "sha256": "a" * 64, "content_sha256": "b" * 64}
        last = dict(first, first=c, last=c)

        def check(segments):
            data = {"dataset": "addresses", "release": "sample", "segments": segments}
            path.write_text(json.dumps(data))
            validate.manifest(path)

        check([first, last])
        for bad in [
            [],
            [dict(first, sha256="g" * 64)],
            [dict(first, content_sha256="0" * 63)],
            [{k: v for k, v in first.items() if k != "content_sha256"}],
            [dict(first, first=c)],
            [dict(first, last=c + "0")],
            [last, first],
            [first, dict(last, first=b)],
        ]:
            with self.subTest(segments=bad), self.assertRaises(ValueError):
                check(bad)


if __name__ == "__main__":
    unittest.main()
