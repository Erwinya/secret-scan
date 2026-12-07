# secret-scan

Scan a directory or file for common secret patterns (API keys, tokens, private keys).

Intended as a local pre-commit / hygiene helper — not a replacement for enterprise DLP.

## Status

Scanner with file/directory support, redacted snippets, path filters, unit tests, and multi-OS CI.

## Rules

- `aws_access_key`
- `github_pat`
- `slack_token`
- `generic_api_key`
- `private_key`
- `jwt`

## Run

```powershell
python src\secret_scan.py --path samples
python src\secret_scan.py --path samples\leaks.txt --json
python src\secret_scan.py --path . --max-bytes 1048576
```

`samples/leaks.txt` contains **intentionally fake** placeholders for demos.  
`samples/clean.txt` should report no findings.

Matched secret values are replaced with `***REDACTED***` in output snippets. Finding paths are reported relative to the scan root when possible.

### Input guards

- Files larger than `--max-bytes` (default 2 MiB) are skipped.
- Files with a NUL byte in the first 8 KiB are treated as binary and skipped.
- Invalid `--max-bytes` values exit `2`.

### Allowlist (`.secretignore`)

Place a `.secretignore` file in the scan root (or pass `--ignore-file`) to skip known demo/fixture paths:

```text
# one pattern per line
samples/leaks.txt
**/fixtures/*
```

`samples/.secretignore` skips `samples/leaks.txt` when scanning that folder. Missing or invalid `--ignore-file` paths exit `2`.

## Tests

```powershell
python -m unittest discover -s tests -v
```

## Exit codes

- `0` — no findings
- `1` — one or more potential secrets
- `2` — path not found / bad ignore file / invalid flags / read error

In PowerShell, check `$LASTEXITCODE` after a scan:

```powershell
python src\secret_scan.py --path samples
if ($LASTEXITCODE -eq 1) { Write-Host "Potential secrets found" }
```

## Requirements

- Python 3.10+
- Standard library only (`requirements.txt` documents this; no packages to install)

## License

MIT
