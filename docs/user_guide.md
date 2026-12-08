# BONEL User Guide (MVP)

## Important: Authorized Use Only

BONEL is for security testing on systems and networks you own or have explicit written permission to assess.
Unauthorized scanning may be illegal and harmful.

## Basic Scan

```bash
python bonel.py scan --target 192.168.1.10
```

A real scan asks for explicit authorization confirmation. In scripts or
non-interactive sessions, pass the flag yourself:

```bash
python bonel.py scan --target 192.168.1.10 --i-have-authorization
```

To preview the nmap commands without any network traffic:

```bash
python bonel.py scan --target 192.168.1.10 --dry-run
```

What a real scan does:
1. Validates the target
2. Discovers hosts (best effort)
3. Runs an Nmap scan
4. Parses Nmap XML into normalized JSON
5. Sends structured results to Ollama for analysis (unless `--no-ai`)
6. Generates a PDF report (unless `--no-report`)

## Options

- `--profile quick|standard|deep` : scan intensity/profile
- `--ports 22,80,443` : custom ports
- `--output myscan` : output base name
- `--no-ai` : skip AI analysis
- `--no-report` : skip PDF report generation
- `--i-have-authorization` : explicit authorization (required for non-interactive runs)
- `--dry-run` : print nmap commands without scanning

## Examples

```bash
# Quick local scan without AI
python bonel.py scan --target 127.0.0.1 --profile quick --no-ai

# Standard scan with AI and PDF report
python bonel.py scan --target 192.168.1.10 --profile standard

# Scan specific ports
python bonel.py scan --target 192.168.1.10 --ports 22,80,443,3306 --no-ai
```

## Outputs

- JSON: `data/scans/<name>.json`
- Raw Nmap XML: `data/scans/<name>.xml`
- PDF report: `data/reports/<name>.pdf`
- SQLite database: `data/bonel.db` (created automatically)
- Logs: `logs/bonel.log`

## History

Each scan is persisted in the local SQLite database. List recent scans with:

```bash
python bonel.py history
python bonel.py history --limit 50
```

## HTTP API

```bash
pip install -r requirements-web.txt
export BONEL_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn backend.main:app --reload
```

All `/scans` routes require the `X-API-Key` header. If `BONEL_API_KEY` is not
configured, these routes return `503` (fail closed); `/health` stays public.

- `POST /scans` runs a scan synchronously and returns the full result.
- `GET /scans` lists stored scans.
- `GET /scans/{id}` returns a stored scan (full JSON when the artifact exists).
- `429` + `Retry-After` when scans are requested too quickly.
- Swagger UI: <http://localhost:8000/docs>

Example:

```bash
curl -X POST http://localhost:8000/scans \
  -H 'Content-Type: application/json' \
  -H "X-API-Key: $BONEL_API_KEY" \
  -d '{"target": "127.0.0.1", "profile": "quick", "run_ai": false}'
```

## Rate Limiting

Real scans are throttled by `BONEL_MIN_SCAN_INTERVAL` (default: 2 seconds,
persisted in `data/.scan_throttle`). Dry runs do not count. Set it to `0` only
on an isolated lab where repeated scans are intentional.

## Target Notes

IP addresses and CIDR ranges are preferred because they define an explicit
scope. If you pass a hostname, nmap resolves it and may scan several addresses;
BONEL logs a warning in that case.

## Interpreting Results

- **Observed facts**: ports/services detected by the scanner
- **Potential risks**: items that need verification (version exposure, config, etc.)
- **Confirmed vulnerabilities**: not claimed by MVP unless backed by evidence (future CVE engine)

The AI summary is an aid to interpretation, not a source of truth.
