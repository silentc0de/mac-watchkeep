import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("log-integrity.py").resolve()


class IntegrityTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.live, self.rotated = root / "audit", root / "audit.0"
        self.live.write_bytes(b"first line\n")
        config = root / "config"
        config.write_text(json.dumps({"audit": {"path": str(self.live),
                                                "rotated": str(self.rotated),
                                                "uid": os.getuid()}}))
        self.arguments = ["--state", str(root / "db"), "--config", str(config)]
        self.assertEqual(self.invoke("enroll").returncode, 0)

    def invoke(self, mode, *args):
        return subprocess.run([sys.executable, "-I", str(SCRIPT), mode,
                               *self.arguments, *args], capture_output=True, text=True)

    def expect(self, issue=None):
        result = self.invoke("check")
        self.assertEqual(result.returncode, 2 if issue else 0, result)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([row["issue"] for row in rows], [issue] if issue else [])
        self.assertEqual(self.invoke("check", "--after", "1").stdout, "")

    def test_unchanged(self):
        self.expect()

    def test_append_with_markup(self):
        with self.live.open("ab") as stream:
            stream.write(b'first line appended with shell syntax $(printf test)\n')
        self.expect()

    def test_rewrite_same_size(self):
        self.live.write_bytes(b"false line\n")
        self.expect("previous_bytes_changed")

    def test_rewrite_and_append(self):
        self.live.write_bytes(b"false line\nnew entries appended\n")
        self.expect("previous_bytes_changed")

    def test_truncation(self):
        self.live.write_bytes(b"")
        self.expect("truncated")

    def test_missing(self):
        self.live.unlink()
        self.expect("missing")
        self.assertEqual(len(self.invoke("alerts").stdout.splitlines()), 1)

    def test_rotation_with_late_append(self):
        with self.live.open("ab") as stream:
            stream.write(b"second line\n")
        self.live.rename(self.rotated)
        self.live.write_bytes(b"new log\n")
        self.expect()

    def test_unexpected_replacement(self):
        self.live.rename(self.live.with_name("elsewhere"))
        self.live.write_bytes(b"new log\n")
        self.expect("replacement_without_verified_rotation")

    def test_rewrite_in_archive(self):
        self.live.rename(self.rotated)
        self.rotated.write_bytes(b"false line\n")
        self.live.write_bytes(b"new log\n")
        self.expect("replacement_without_verified_rotation")

    def test_symlink(self):
        self.live.rename(self.rotated)
        self.live.symlink_to(self.rotated)
        self.expect("read_or_metadata_violation")

    def test_named_pipe(self):
        self.live.rename(self.rotated)
        os.mkfifo(self.live)
        self.expect("read_or_metadata_violation")

    def test_writable_by_others(self):
        self.live.chmod(0o666)
        self.expect("read_or_metadata_violation")

    def test_hard_link(self):
        os.link(self.live, self.rotated)
        self.expect("read_or_metadata_violation")

    def test_cannot_overwrite_baseline(self):
        self.assertEqual(self.invoke("enroll").returncode, 2)
        self.live.write_bytes(b"false line\n")
        self.expect("previous_bytes_changed")


if __name__ == "__main__":
    unittest.main()
