# secret-scan

Scan a directory or file for common secret patterns (API keys, tokens, private keys).

Intended as a local pre-commit / hygiene helper — not a replacement for enterprise DLP.

## Status

Scanner with file/directory support, redacted snippets, unit tests, and CI.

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
```

`samples/leaks.txt` contains **intentionally fake** placeholders for demos.  
`samples/clean.txt` should report no findings.

Matched secret values are replaced with `***REDACTED***` in output snippets.

### Allowlist (`.secretignore`)

Place a `.secretignore` file in the scan root (or pass `--ignore-file`) to skip known demo/fixture paths:

```text
# one pattern per line
samples/leaks.txt
**/fixtures/*
```

`samples/.secretignore` skips `samples/leaks.txt` when scanning that folder. Invalid patterns exit `2`.

## Tests

```powershell
python -m unittest discover -s tests -v
```

## Exit codes

- `0` — no findings
- `1` — one or more potential secrets
- `2` — path not found / bad ignore file / read error

In PowerShell, check `$LASTEXITCODE` after a scan:

```powershell
python src\secret_scan.py --path samples
if ($LASTEXITCODE -eq 1) { Write-Host "Potential secrets found" }
```

## Requirements

- Python 3.10+
- Standard library only

## License

MIT
