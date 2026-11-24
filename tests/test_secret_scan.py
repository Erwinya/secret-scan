import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import secret_scan  # noqa: E402


class SecretScanTests(unittest.TestCase):
    def test_scan_directory_with_allowlist(self) -> None:
        code = secret_scan.main(["--path", str(ROOT / "samples")])
        self.assertEqual(code, 0)

    def test_scan_file_finds_and_redacts(self) -> None:
        leaks = ROOT / "samples" / "leaks.txt"
        code = secret_scan.main(["--path", str(leaks), "--json"])
        self.assertEqual(code, 1)
        # Capture via direct scan_file for redaction assertion.
        findings = secret_scan.scan_file(leaks)
        self.assertGreaterEqual(len(findings), 1)
        self.assertTrue(all("***REDACTED***" in f.snippet for f in findings))
        self.assertFalse(any("AKIA" in f.snippet for f in findings))

    def test_missing_path_exit_2(self) -> None:
        self.assertEqual(secret_scan.main(["--path", str(ROOT / "missing")]), 2)

    def test_invalid_ignore_pattern_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "note.txt").write_text("hello", encoding="utf-8")
            ignore = root / ".secretignore"
            ignore.write_text("([invalid", encoding="utf-8")
            self.assertEqual(secret_scan.main(["--path", str(root)]), 2)

    def test_json_shape(self) -> None:
        import io
        from unittest.mock import patch

        with patch("sys.stdout", new_callable=io.StringIO) as out:
            code = secret_scan.main(["--path", str(ROOT / "samples" / "clean.txt"), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["findings"], [])


if __name__ == "__main__":
    unittest.main()
