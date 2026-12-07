import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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
        findings = secret_scan.scan_file(leaks, root=leaks)
        self.assertGreaterEqual(len(findings), 1)
        self.assertTrue(all("***REDACTED***" in f.snippet for f in findings))
        self.assertFalse(any("AKIA" in f.snippet for f in findings))
        self.assertTrue(all("/" not in f.path or not Path(f.path).is_absolute() for f in findings))
        self.assertEqual(findings[0].path, "leaks.txt")

    def test_missing_path_exit_2(self) -> None:
        self.assertEqual(secret_scan.main(["--path", str(ROOT / "missing")]), 2)

    def test_invalid_ignore_pattern_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "note.txt").write_text("hello", encoding="utf-8")
            ignore = root / ".secretignore"
            ignore.write_text("([invalid", encoding="utf-8")
            self.assertEqual(secret_scan.main(["--path", str(root)]), 2)

    def test_missing_explicit_ignore_file_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "note.txt").write_text("hello", encoding="utf-8")
            missing = root / "no-such.ignore"
            code = secret_scan.main(["--path", str(root), "--ignore-file", str(missing)])
            self.assertEqual(code, 2)

    def test_json_shape(self) -> None:
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            code = secret_scan.main(["--path", str(ROOT / "samples" / "clean.txt"), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["findings"], [])

    def test_skips_binary_and_oversized_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.txt").write_text("app_name=demo\n", encoding="utf-8")
            # Text-like suffix with a NUL byte should still be treated as binary and skipped.
            (root / "blob.txt").write_bytes(b"plain\x00secret AKIAIOSFODNN7EXAMPLE")
            (root / "huge.txt").write_text('token = "should_be_skipped_because_size"\n', encoding="utf-8")
            # Force oversized skip with a tiny max-bytes while keeping ok.txt eligible.
            code = secret_scan.main(["--path", str(root), "--max-bytes", "20"])
            self.assertEqual(code, 0)

    def test_invalid_max_bytes_exit_2(self) -> None:
        self.assertEqual(secret_scan.main(["--path", str(ROOT / "samples"), "--max-bytes", "0"]), 2)

    def test_relative_paths_in_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "nested"
            target.mkdir()
            leak = target / "creds.txt"
            leak.write_text('api_key = "demo_secret_value_12345678"\n', encoding="utf-8")
            with patch("sys.stdout", new_callable=io.StringIO) as out:
                code = secret_scan.main(["--path", str(root), "--json"])
            self.assertEqual(code, 1)
            payload = json.loads(out.getvalue())
            self.assertEqual(len(payload["findings"]), 1)
            self.assertEqual(payload["findings"][0]["path"], "nested/creds.txt")
            self.assertIn("***REDACTED***", payload["findings"][0]["snippet"])

    def test_basename_allowlist_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "keep.txt").write_text("ok\n", encoding="utf-8")
            (root / "fixture.env").write_text('api_key = "demo_secret_value_12345678"\n', encoding="utf-8")
            ignore = root / ".secretignore"
            ignore.write_text("fixture.env\n", encoding="utf-8")
            self.assertEqual(secret_scan.main(["--path", str(root)]), 0)


if __name__ == "__main__":
    unittest.main()
