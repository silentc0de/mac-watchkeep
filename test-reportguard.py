import datetime as dt
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import reportguard
import watchkeep


class ReportBoundaryTest(unittest.TestCase):
    def test_retained_lines_are_parsed_in_guard(self):
        now = time.time()
        date = dt.datetime.fromtimestamp(now, watchkeep.UTC).strftime("%Y%m%d")
        stamp = dt.datetime.fromtimestamp(now, watchkeep.UTC).isoformat()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            current = root / f"events-{date}.jsonl"
            rotated = root / f"events-{date}-1.jsonl"
            old = dt.datetime.fromtimestamp(now - 60, watchkeep.UTC).isoformat()
            rotated.write_text(json.dumps({"time": old, "kind": "old"}) + "\n"
                               + json.dumps({"time": stamp, "kind": "rotation"}) + "\n")
            current.write_bytes(b'\xffbad line\n' +
                                (json.dumps({"time": stamp, "kind": "safe", "process": "example"}) + "\n"
                                 + json.dumps({"time": stamp, "kind": "probe", "process": "$(printf test)"}) + "\n").encode())
            current.chmod(0o600)
            rotated.chmod(0o600)
            with patch("watchkeep.json.loads", side_effect=AssertionError("parent parsed retained data")):
                payload = watchkeep.report_payload(root, now - 10, now + 10)
            report = reportguard.render(payload)
        self.assertEqual([row["kind"] for row in report["rows"]], ["digest_header", "rotation", "safe"])
        self.assertEqual(report["rows"][0]["held_back"], 2)

    def test_sampling_bound_drops_partial_line(self):
        now = time.time()
        date = dt.datetime.fromtimestamp(now, watchkeep.UTC).strftime("%Y%m%d")
        stamp = dt.datetime.fromtimestamp(now, watchkeep.UTC).isoformat()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / f"events-{date}.jsonl"
            path.write_text("a" * 1024 + "\n" + json.dumps({"time": stamp, "kind": "kept"}) + "\n")
            path.chmod(0o600)
            with patch.object(watchkeep, "REPORT_BYTES", 128):
                payload = watchkeep.report_payload(root, now - 2, now + 2)
        report = reportguard.render(payload)
        self.assertIn("Input cap reached", report["text"])
        self.assertEqual(report["rows"][-1]["kind"], "kept")


if __name__ == "__main__":
    unittest.main()
