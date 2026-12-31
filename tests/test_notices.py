"""Synthetic fixtures for notice collection. No compiler or network required."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import notices


class NoticeTests(unittest.TestCase):
    def test_exact_bytes_and_sorted_paths(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            nested = root / "sub"
            nested.mkdir()
            (root / "copyright").mkdir()
            (root / "LICENSE").write_bytes(b"fixture\r\nsecond line\r\n")
            (nested / "NOTICE").write_bytes(b"no final newline")
            (root / "COPYRIGHT.txt").write_bytes(b"fixture authors")
            docs = notices.documents("fixture", root, {nested})
            self.assertEqual([name for name, _ in docs], ["COPYRIGHT.txt", "LICENSE", "sub/NOTICE"])
            result = notices.render([("fixture", "v1", ["fixture"], docs)])
            self.assertIn(b"fixture\r\nsecond line\r\n", result)
            self.assertIn(b"no final newline", result)
            self.assertNotIn(str(root).encode(), result)

    def test_missing_companion_and_empty_license(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            license_file = root / "LICENSE"
            license_file.write_bytes(b"fixture")
            with self.assertRaisesRegex(ValueError, "LICENSE-3RD-PARTY"):
                notices.documents("modernc.org/sqlite", root, set())
            license_file.write_bytes(b"")
            with self.assertRaises(ValueError):
                notices.documents("fixture", root, set())

    def test_reject_outside_package(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            with self.assertRaisesRegex(ValueError, "outside"):
                notices.documents("fixture", root, {root.parent})


if __name__ == "__main__":
    unittest.main()
