#!/usr/bin/env python3
"""Scan text files for common secret patterns."""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", ".idea", ".local-full"}
TEXT_SUFFIXES = {
    ".py", ".js", ".ts", ".tsx", ".java", ".go", ".rs", ".c", ".cpp", ".h", ".hpp",
    ".json", ".yml", ".yaml", ".toml", ".env", ".ini", ".md", ".txt", ".xml", ".properties",
}
DEFAULT_MAX_BYTES = 2 * 1024 * 1024
BINARY_SAMPLE_BYTES = 8192

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_pat", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("generic_api_key", re.compile(r"(?i)(api[_-]?key|secret|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")),
]


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    snippet: str


def redact_line(line: str, match: re.Match[str]) -> str:
    start, end = match.span()
    redacted = line[:start] + "***REDACTED***" + line[end:]
    snippet = redacted.strip()
    if len(snippet) > 120:
        snippet = snippet[:117] + "..."
    return snippet


def display_path(path: Path, root: Path) -> str:
    """Prefer a stable relative path under the scan root."""
    base = root if root.is_dir() else root.parent
    try:
        return str(path.resolve().relative_to(base.resolve())).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


def is_probably_binary(path: Path, sample_size: int = BINARY_SAMPLE_BYTES) -> bool:
    try:
        with path.open("rb") as fh:
            chunk = fh.read(sample_size)
    except OSError as ex:
        raise OSError(f"cannot read {path}: {ex}") from ex
    return b"\x00" in chunk


def should_skip_file(path: Path, max_bytes: int) -> bool:
    try:
        size = path.stat().st_size
    except OSError as ex:
        raise OSError(f"cannot stat {path}: {ex}") from ex
    if size > max_bytes:
        return True
    return is_probably_binary(path)


def load_ignore_patterns(root: Path, explicit: Path | None = None) -> list[re.Pattern[str]]:
    """Load path allowlist patterns from .secretignore (one glob-ish regex per line)."""
    if explicit is not None:
        if not explicit.is_file():
            raise ValueError(f"ignore file not found: {explicit}")
        path = explicit
    else:
        path = root / ".secretignore"
        if not path.is_file():
            return []
    patterns: list[re.Pattern[str]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as ex:
        raise ValueError(f"cannot read ignore file: {ex}") from ex
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if "*" in line and not any(ch in line for ch in ".+?[](){}^$|\\"):
                escaped = re.escape(line).replace(r"\*", ".*")
                patterns.append(re.compile(escaped, re.IGNORECASE))
            else:
                patterns.append(re.compile(line, re.IGNORECASE))
        except re.error as ex:
            raise ValueError(f"invalid ignore pattern {line!r}: {ex}") from ex
    return patterns


def is_ignored(path: Path, root: Path, ignore_patterns: list[re.Pattern[str]]) -> bool:
    if not ignore_patterns:
        return False
    try:
        rel = str(path.relative_to(root)).replace("\\", "/")
    except ValueError:
        rel = str(path).replace("\\", "/")
    name = path.name
    candidates = {rel, name, f"**/{name}"}
    return any(p.search(c) for c in candidates for p in ignore_patterns)


def iter_files(
    root: Path,
    ignore_patterns: list[re.Pattern[str]] | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> list[Path]:
    ignore_patterns = ignore_patterns or []
    if root.is_file():
        if should_skip_file(root, max_bytes):
            return []
        return [root]
    files: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.name == ".secretignore":
            continue
        if is_ignored(path, root, ignore_patterns):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in {".env", "Dockerfile"}:
            continue
        if should_skip_file(path, max_bytes):
            continue
        files.append(path)
    return sorted(files)


def scan_file(path: Path, root: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as ex:
        raise OSError(f"cannot read {path}: {ex}") from ex
    shown = display_path(path, root) if root is not None else str(path).replace("\\", "/")
    for i, line in enumerate(text.splitlines(), 1):
        for rule, pattern in PATTERNS:
            for match in pattern.finditer(line):
                findings.append(Finding(shown, i, rule, redact_line(line, match)))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan a directory or file for secret-like strings")
    parser.add_argument("--path", default=".", help="Directory or file to scan")
    parser.add_argument("--json", action="store_true", help="Emit findings as JSON")
    parser.add_argument(
        "--ignore-file",
        type=Path,
        help="Allowlist file (default: <path>/.secretignore when path is a directory)",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        help=f"Skip files larger than this many bytes (default: {DEFAULT_MAX_BYTES})",
    )
    args = parser.parse_args(argv)

    if args.max_bytes < 1:
        print("error: --max-bytes must be >= 1", file=sys.stderr)
        return 2

    root = Path(args.path)
    if not root.exists():
        print(f"error: path not found: {root}", file=sys.stderr)
        return 2

    ignore_root = root if root.is_dir() else root.parent
    try:
        ignore_patterns = load_ignore_patterns(ignore_root, args.ignore_file)
        findings: list[Finding] = []
        for file_path in iter_files(root, ignore_patterns, max_bytes=args.max_bytes):
            findings.extend(scan_file(file_path, root=root))
    except (OSError, ValueError) as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"findings": [asdict(f) for f in findings]}, indent=2))
    elif not findings:
        print("No secrets detected.")
    else:
        print(f"Found {len(findings)} potential secret(s):")
        for f in findings:
            snippet = f.snippet.lstrip("\ufeff")
            print(f"  {f.path}:{f.line} [{f.rule}] {snippet}")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
