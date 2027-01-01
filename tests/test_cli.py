from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "secure POSIX traversal required")
class Integration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "archive"
        self.root.mkdir()
        (self.root / "a.txt").write_text("alpha\n")
        (self.root / "nested").mkdir()
        (self.root / "nested" / "b.txt").write_bytes(b"beta")
        self.manifest = self.base / "manifest.json"

    def cli(self, *args, code=0):
        p = subprocess.run([sys.executable, "-m", "archiveguard", *map(str, args)],
                           cwd=PROJECT, capture_output=True, text=True, timeout=15)
        self.assertEqual(p.returncode, code, (p.stdout, p.stderr))
        return p

    def create(self, code=0):
        return self.cli("create", self.root, "-o", self.manifest, code=code)

    def verify(self, code=0):
        return json.loads(self.cli("verify", self.root, "-m", self.manifest, "--json", code=code).stdout)

    def test_deterministic_reproducible_and_correct_hashes(self):
        self.create()
        other = self.base / "other.json"
        self.cli("create", self.root, "-o", other)
        self.assertEqual(self.manifest.read_bytes(), other.read_bytes())
        files = json.loads(self.manifest.read_text())["files"]
        self.assertEqual([x["path"] for x in files], ["a.txt", "nested/b.txt"])
        self.assertEqual(files[0]["sha256"], hashlib.sha256(b"alpha\n").hexdigest())
        self.assertEqual(files[1]["size"], 4)
        self.assertEqual(self.verify()["status"], "ok")

    def test_changes_missing_extra_and_same_size_mutation(self):
        self.create()
        (self.root / "a.txt").write_bytes(b"omega\n")
        (self.root / "nested" / "b.txt").unlink()
        (self.root / "new.txt").write_text("extra")
        report = self.verify(code=1)
        self.assertEqual(report["missing"], ["nested/b.txt"])
        self.assertEqual(report["extra"], ["new.txt"])
        self.assertEqual(report["changed"][0]["path"], "a.txt")
        self.assertEqual(report["changed"][0]["expected_size"], report["changed"][0]["actual_size"])
        self.assertEqual(report["status"], "mismatch")
        p = self.cli("verify", self.root, "-m", self.manifest, code=1)
        self.assertIn("MISSING", p.stdout)
        self.assertIn("CHANGED", p.stdout)
        self.assertIn("EXTRA", p.stdout)

    def test_secret_exclusions_and_no_secret_hash(self):
        (self.root / ".env").write_text("secret")
        (self.root / ".env.local").write_text("secret")
        (self.root / "private.PEM").write_text("secret")
        (self.root / ".git").mkdir()
        (self.root / ".git" / "config").write_text("secret")
        self.create()
        self.assertNotIn("secret", self.manifest.read_text().replace("default-secret-exclusions-v1", ""))
        self.assertNotIn(hashlib.sha256(b"secret").hexdigest(), self.manifest.read_text())
        report = self.verify()
        self.assertEqual(report["excluded"], [".env", ".env.local", ".git", "private.PEM"])
        self.assertEqual(report["actual_count"], 2)

    def test_symlink_create_rejected(self):
        target = self.base / "outside.txt"
        target.write_text("outside data")
        (self.root / "escape").symlink_to(target)
        self.create(code=2)
        self.assertFalse(self.manifest.exists())

    def test_symlink_added_is_unsafe(self):
        self.create()
        (self.root / "a.txt").unlink()
        (self.root / "a.txt").symlink_to(self.base / "outside.txt")
        report = self.verify(code=2)
        self.assertEqual(report["missing"], ["a.txt"])
        self.assertEqual(report["unsafe"], [{"path": "a.txt", "reason": "symlink not followed"}])

    def test_directory_symlink_and_root_symlink(self):
        linkroot = self.base / "link"
        linkroot.symlink_to(self.root, target_is_directory=True)
        self.cli("create", linkroot, "-o", self.manifest, code=2)
        (self.root / "loop").symlink_to(self.root, target_is_directory=True)
        self.create(code=2)
        self.assertFalse(self.manifest.exists())

    def test_fifo_rejected_without_hanging(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("FIFO unsupported")
        os.mkfifo(self.root / "pipe")
        self.create(code=2)

    def test_no_overwrite(self):
        self.create()
        before = self.manifest.read_bytes()
        (self.root / "new.txt").write_text("new")
        self.create(code=2)
        self.assertEqual(before, self.manifest.read_bytes())

    def test_manifest_inside_root_rejected(self):
        output = self.root / "manifest.json"
        self.cli("create", self.root, "-o", output, code=2)
        self.assertFalse(output.exists())

    def test_reject_unsafe_manifest_paths(self):
        self.create()
        obj = json.loads(self.manifest.read_text())
        for invalid in ["../secret", "/etc/passwd", "a/../b", "a//b", "C:/secret", "a\\b", ".env", "a\n"]:
            with self.subTest(invalid=invalid):
                candidate = json.loads(json.dumps(obj))
                candidate["files"][0]["path"] = invalid
                self.manifest.write_text(json.dumps(candidate))
                self.assertEqual(self.verify(code=2)["status"], "error")

    def test_reject_duplicate_paths_and_fields(self):
        self.create()
        obj = json.loads(self.manifest.read_text())
        obj["files"].append(obj["files"][0])
        self.manifest.write_text(json.dumps(obj))
        self.assertEqual(self.verify(code=2)["status"], "error")
        self.manifest.write_text('{"format":"archiveguard-v1","format":"duplicate","files":[],"exclusion_policy":"default-secret-exclusions-v1"}')
        self.assertEqual(self.verify(code=2)["status"], "error")

    def test_reject_bad_hash_and_size(self):
        self.create()
        obj = json.loads(self.manifest.read_text())
        obj["files"][0]["sha256"] = "x"*64
        self.manifest.write_text(json.dumps(obj))
        self.assertEqual(self.verify(code=2)["status"], "error")
        obj["files"][0]["sha256"] = "0"*64
        obj["files"][0]["size"] = True
        self.manifest.write_text(json.dumps(obj))
        self.assertEqual(self.verify(code=2)["status"], "error")

    def test_manifest_symlink_and_fifo_are_rejected(self):
        self.create()
        alternate = self.base / "alternate.json"
        alternate.symlink_to(self.manifest)
        self.cli("verify", self.root, "-m", alternate, "--json", code=2)
        if hasattr(os, "mkfifo"):
            fifo = self.base / "fifo.json"
            os.mkfifo(fifo)
            self.cli("verify", self.root, "-m", fifo, "--json", code=2)

    def test_manifest_file_ancestor_conflict(self):
        self.create()
        obj = json.loads(self.manifest.read_text())
        obj["files"].append({"path": "a.txt/child", "sha256": "0"*64, "size": 0})
        self.manifest.write_text(json.dumps(obj))
        self.assertEqual(self.verify(code=2)["status"], "error")

    def test_utf8_paths_and_empty_file(self):
        (self.root / "café space.txt").touch()
        self.create()
        self.assertEqual(self.verify()["actual_count"], 3)
        obj = json.loads(self.manifest.read_text())
        e = next(x for x in obj["files"] if x["path"] == "café space.txt")
        self.assertEqual(e["sha256"], hashlib.sha256(b"").hexdigest())

    def test_unsupported_filename(self):
        (self.root / "colon:name").write_text("unsafe")
        self.create(code=2)

    def test_empty_root(self):
        empty = self.base / "empty"
        empty.mkdir()
        self.cli("create", empty, "-o", self.manifest)
        self.assertEqual(json.loads(self.cli("verify", empty, "-m", self.manifest, "--json").stdout)["actual_count"], 0)

    def test_missing_root_or_manifest_json_error(self):
        self.assertEqual(self.verify(code=2)["status"], "error")
        self.create()
        lost = self.base / "absent"
        self.assertEqual(json.loads(self.cli("verify", lost, "-m", self.manifest, "--json", code=2).stdout)["status"], "error")


if __name__ == "__main__":
    unittest.main()
