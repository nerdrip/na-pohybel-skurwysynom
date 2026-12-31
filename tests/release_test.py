"""Offline release checks on synthetic files only, no production material."""
import hashlib
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import scan
import release


def cpio(name, body=b"", mode=stat.S_IFREG | 0o644):
    label = name.encode() + b"\0"
    fields = [1, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(label), 0]
    data = b"070701" + b"".join(f"{n:08x}".encode() for n in fields) + label
    return data + b"\0" * (-len(data) % 4) + body + b"\0" * (-len(body) % 4)


class ReleaseTest(unittest.TestCase):
    def test_patterns_and_redaction(self):
        for kind, data in [
            ("provider-key", b"sk-" + b"fixture" * 7),
            ("private-key", b"-----BEGIN " + b"PRIVATE KEY-----"),
            ("authorization", b"Bearer " + b"X" * 45),
            ("credential", b"password=" + b"test" * 5),
            ("inline-credential", b"https://fixture:" + b"test@example.org"),
        ]:
            report = list(scan.findings(data))
            self.assertIn(kind, report)
            self.assertNotIn(data.decode(), str(report))
        self.assertEqual(list(scan.findings(b"192.0.2.1 2001:db8::1")), [])

    def test_archive_rejection(self):
        for name, mode in [
            ("../bad", stat.S_IFREG | 0o644),
            ("/tmp/file", stat.S_IFREG | 0o644),
            ("link", stat.S_IFLNK | 0o777),
            ("writable", stat.S_IFREG | 0o666),
            ("privileged", stat.S_IFREG | 0o4755),
            ("dir\\escape", stat.S_IFREG | 0o644),
        ]:
            with self.assertRaises(ValueError):
                scan.member(name, mode, 0)
        data = cpio("./usr/bin/npsctl", b"synthetic") + cpio("TRAILER!!!")
        self.assertEqual(list(scan.newc(data)), [("usr/bin/npsctl", b"synthetic")])
        with self.assertRaises(ValueError):
            list(scan.newc(data[:-20]))

    def test_packaged_content(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "dist").mkdir()
            path = root / "dist" / "nps-test.zip"
            info = zipfile.ZipInfo("index.php")
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr(info, b"sk-" + b"fixture" * 7, compress_type=zipfile.ZIP_DEFLATED)
            totals, findings = scan.scan(root)
            self.assertEqual(totals["package_members"], 1)
            self.assertIn(("provider-key", "dist/nps-test.zip/index.php"), findings)

    def test_notice_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "LICENSE"
            raw = b"Apache License\nVersion 2.0"
            p.write_bytes(raw)
            notice = release.licenses(Path(d))
            self.assertEqual(notice["licenses"][0]["license"]["id"], "Apache-2.0")
            self.assertIn(hashlib.sha256(raw).hexdigest(), notice["properties"][0]["value"])

    @unittest.skipUnless(shutil.which("git"), "requires git")
    def test_unreachable_git_blob(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            self.assertEqual(release.observed_head(root), "uncommitted")
            data = b"sk-" + b"fixture" * 7
            subprocess.run(["git", "-C", str(root), "hash-object", "-w", "--stdin"],
                           check=True, input=data, stdout=subprocess.PIPE)
            totals, findings = scan.scan(root)
            self.assertEqual(totals["git_objects"], 1)
            self.assertEqual({rule for rule, _ in findings}, {"provider-key"})


if __name__ == "__main__":
    unittest.main()
