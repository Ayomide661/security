import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "projects"
for name in ("ssh-log-analyzer", "file-integrity-checker", "security-headers"):
    sys.path.insert(0, str(ROOT / name))

from analyzer import analyze
from headers import EXPECTED, missing_headers
from integrity import compare, snapshot


class ToolTests(unittest.TestCase):
    def test_flags_brute_force_with_success(self):
        lines = (ROOT / "ssh-log-analyzer" / "sample_auth.log").read_text().splitlines()
        results = analyze(lines)
        self.assertEqual([r["ip"] for r in results], ["203.0.113.7"])
        self.assertTrue(results[0]["success_after_failures"])

    def test_username_cannot_spoof_source_ip(self):
        line = ("x sshd[1]: Failed password for invalid user a from 192.0.2.1 port 1 "
                "from 203.0.113.9 port 22 ssh2")
        self.assertEqual(analyze([line], threshold=1)[0]["ip"], "203.0.113.9")

    def test_detects_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a").write_text("1")
            (root / "b").write_text("1")
            before = snapshot(root)
            (root / "a").write_text("2")
            (root / "b").unlink()
            (root / "c").write_text("3")
            self.assertEqual(compare(before, snapshot(root)),
                             {"added": ["c"], "removed": ["b"], "modified": ["a"]})

    def test_headers_are_case_insensitive(self):
        self.assertEqual(missing_headers([h.upper() for h in EXPECTED]), {})
        self.assertEqual(len(missing_headers([])), len(EXPECTED))


if __name__ == "__main__":
    unittest.main()
