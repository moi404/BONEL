# BONEL — AI-Powered Network Security Intelligence Platform

**BONEL** is an intelligent network security analysis platform designed to transform raw network reconnaissance data into actionable security intelligence.

> **Slogan:** *Discover. Understand. Secure.*  
> **Developer:** MOI_404  
> **Domain:** Cybersecurity, Network Security, AI & Automation

BONEL goes beyond traditional port scanning. It combines network discovery, service identification, vulnerability intelligence, risk assessment, and local AI analysis to help understand the security posture of an authorized network infrastructure.

BONEL ships its **own native scanner** (Python + asyncio). It does not invoke
Nmap or depend on any external scanning binary.

---

## Vision

Traditional scanners tell you *what is open*. BONEL aims to explain *what it means*, *how risky it is*, and *what to do about it* — while clearly separating observed facts, hypotheses, and confirmed risks.

## Core Capabilities (Planned)

- **Network Discovery** — identify live hosts, gateways, and network assets
- **Intelligent Port Scanning** — TCP/UDP scanning with configurable profiles
- **Service Intelligence** — detect services, versions, and technologies
- **Vulnerability Intelligence** — correlate findings with CVE/NVD/OSV/CISA KEV
- **AI Security Analysis** — local LLM analysis via Ollama (Qwen3)
- **Risk Assessment** — prioritize findings by exposure, impact, and confidence
- **Remediation Intelligence** — actionable, context-aware recommendations
- **Reporting Engine** — technical & executive reports (PDF/HTML/JSON/CSV)
- **Dashboard** — web interface for scans, history, and results

## MVP Scope (Phase 1)

The first milestone is a working end-to-end pipeline:

```text
Network Discovery -> Native TCP Engine -> Service Fingerprinting -> JSON Data -> Ollama/Qwen3 Analysis -> PDF Report
```

### MVP Features
- Discover hosts on an authorized target (native TCP discovery)
- Scan TCP ports with asyncio and detect services from banners
- Normalize typed results to JSON
- Analyze results with a local Ollama model
- Generate a PDF report

## Project Structure

```text
BONEL/
├── backend/
│   ├── api/                # FastAPI schemas and /scans routes
│   ├── cli/                # Banner, Rich display and command handlers
│   ├── core/               # Native engine, discovery, fingerprinting, reporting
│   ├── ai/                 # Ollama client, prompts, analyzer, validation
│   ├── database/           # SQLAlchemy models, connection, repositories
│   ├── utils/              # Atomic IO, logging, validation
│   ├── models.py           # Typed Pydantic scan models
│   └── main.py             # FastAPI application
├── frontend/               # React dashboard (future)
├── data/
│   ├── scans/              # Raw/normalized scan outputs
│   ├── reports/            # Generated reports
│   ├── samples/            # Sample data for tests/demos
│   └── bonel.db            # Local SQLite database (generated)
├── tests/                  # Automated tests
├── docs/                   # Architecture and usage docs
├── scripts/                # Helper scripts
├── bonel.py                # Thin CLI entry point
├── requirements.txt
├── .env.example
└── README.md
```

## Requirements

- Python 3.10+
- (Optional for AI analysis) [Ollama](https://ollama.com/) running locally with a model (e.g. `qwen3:8b`)
- Linux recommended (Kali/Ubuntu) for full network scanning capabilities

No Nmap installation is required: the scanner is implemented in Python.

Dependency sets:
- `requirements.txt` — MVP runtime (native scanner, JSON, AI client, PDF, terminal UI)
- `requirements-dev.txt` — tests and linting (`pytest`, `ruff`)
- `requirements-web.txt` — web API extras (FastAPI, PostgreSQL driver)

## Quick Start

```bash
# 1. Clone and enter the project
git clone <your-repo-url> BONEL
cd BONEL

# 2. Create a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
cp .env.example .env

# 5. Run a scan (authorized targets only!)
python bonel.py scan --target 127.0.0.1

# 6. Check local scan history (SQLite)
python bonel.py history
```

## CLI Usage (MVP)

```bash
# Basic scan
python bonel.py scan --target 192.168.1.10

# Scan a subnet (discovery + scan)
python bonel.py scan --target 192.168.1.0/24

# Skip AI analysis (scan + report only)
python bonel.py scan --target 192.168.1.10 --no-ai

# Custom output name
python bonel.py scan --target 192.168.1.10 --output my_scan

# List recent scans stored in the local database
python bonel.py history --limit 10

# Non-interactive/scripted scan: explicit authorization required
python bonel.py scan --target 192.168.1.10 --i-have-authorization

# Dry run: show the native scan plan without generating traffic
python bonel.py scan --target 192.168.1.10 --dry-run
```

### Native engine profiles

| Profile | TCP ports | Typical use |
|---|---|---|
| `quick` | 96 curated common ports | Fast triage |
| `standard` | 1–1024 + common high ports | Default audit |
| `deep` | 1–65535 | Full TCP sweep (slower) |

Use `--ports 22,80,8000-8100` to override the profile. The engine performs
non-privileged TCP connect scans, so it does not need root. UDP, SYN/stealth
scans and raw-packet OS fingerprinting are not part of the MVP; the OS field is
only filled when a service banner provides a clear hint.

> ⚠️ **Legal & Ethical Notice:** BONEL must only be used against networks and systems you own or have explicit written permission to test. Unauthorized scanning may be illegal.

## Configuration

BONEL reads `.env` from the project root. Every variable uses the `BONEL_`
prefix; copy `.env.example` to `.env` and adjust values.

| Variable | Default | Description |
|---|---|---|
| `BONEL_APP_NAME` | `BONEL` | Service name |
| `BONEL_ENV` | `development` | Environment label |
| `BONEL_DEBUG` | `true` | Debug flag |
| `BONEL_DEFAULT_TARGET` | `127.0.0.1` | Default target (reserved) |
| `BONEL_SCAN_TIMEOUT` | `300` | Maximum scan duration (seconds) |
| `BONEL_CONNECT_TIMEOUT` | `0.8` | TCP connect timeout per port (seconds) |
| `BONEL_BANNER_TIMEOUT` | `1.5` | Service banner read timeout (seconds) |
| `BONEL_MAX_CONCURRENCY` | `300` | Concurrent port probes |
| `BONEL_HOST_CONCURRENCY` | `4` | Hosts scanned in parallel |
| `BONEL_SERVICE_DETECTION` | `true` | Enable banner and protocol probing |
| `BONEL_DISCOVERY_TIMEOUT` | `0.6` | Host discovery probe timeout (seconds) |
| `BONEL_DISCOVERY_CONCURRENCY` | `128` | Concurrent discovery probes |
| `BONEL_DATABASE_URL` | `sqlite:///./data/bonel.db` | Database URL (relative SQLite paths resolve from the project root) |
| `BONEL_OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama endpoint |
| `BONEL_OLLAMA_MODEL` | `qwen3:8b` | Local model used for analysis |
| `BONEL_OLLAMA_TIMEOUT` | `120` | AI request timeout (seconds) |
| `BONEL_REPORTS_DIR` | `./data/reports` | PDF output directory |
| `BONEL_SCANS_DIR` | `./data/scans` | JSON output directory |
| `BONEL_API_HOST` | `0.0.0.0` | API bind host |
| `BONEL_API_PORT` | `8000` | API port |
| `BONEL_API_KEY` | *(empty)* | Required for all `/scans` API routes |
| `BONEL_MIN_SCAN_INTERVAL` | `2` | Minimum delay between real scans (seconds) |

Notes:
- Relative paths are anchored to the project root, whatever the launch directory.
- `.env` is ignored by git. Never commit it or paste its contents in issues.
- Generate a strong API key with:
  `python -c "import secrets; print(secrets.token_urlsafe(32))"`.

## Security & Responsible Use

- **Authorization gate (CLI)**: every real scan requires interactive confirmation.
  Scripts must pass `--i-have-authorization`; non-interactive runs without it are refused.
- **Dry run**: `--dry-run` prints the native scan plan without network traffic.
- **API authentication**: all `/scans` routes require the `X-API-Key` header.
  If `BONEL_API_KEY` is not set, the API fails closed (HTTP 503) rather than
  exposing an unauthenticated scanner. `/health` stays public.
- **Rate limiting**: `BONEL_MIN_SCAN_INTERVAL` enforces a persistent delay
  between real scans (dry runs are not counted). The API returns `429` with
  `Retry-After`.
- **Log rotation**: `logs/bonel.log` rotates at 2 MB with 3 backups.
- **Secrets**: `.env` is git-ignored; keep API keys and tokens out of the repo.

## API (MVP)

```bash
# Install web extras once
pip install -r requirements-web.txt

# Configure an API key (required for /scans routes)
export BONEL_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"

# Run the API
uvicorn backend.main:app --reload
```

Endpoints:
- `GET /health` — service status (public)
- `POST /scans` — run a scan synchronously (`target`, `profile`, `ports`, `run_ai`, `generate_report`)
- `GET /scans` — list stored scans (`limit`, `offset`)
- `GET /scans/{id}` — full stored scan (from the JSON artifact when available)

All `/scans` routes require `X-API-Key`:

```bash
curl -X POST http://localhost:8000/scans \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $BONEL_API_KEY" \
  -d '{"target": "127.0.0.1", "profile": "quick", "run_ai": false}'
```

Interactive docs: <http://localhost:8000/docs>

## Roadmap

- [x] Phase 1 — BONEL Core (native TCP engine, discovery, fingerprinting, SQLite history)
- [ ] Phase 2 — Service Intelligence
- [ ] Phase 3 — Vulnerability Intelligence (NVD/CVE/OSV/CISA KEV)
- [ ] Phase 4 — BONEL AI (Ollama/Qwen3 structured analysis)
- [ ] Phase 5 — Risk Engine
- [ ] Phase 6 — Remediation & Reporting
- [ ] Phase 7 — Web Interface (FastAPI + React)
- [ ] Phase 8 — BONEL Advanced

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — architecture overview
- [`docs/installation.md`](docs/installation.md) — setup guide
- [`docs/user_guide.md`](docs/user_guide.md) — usage guide

## License

TBD (to be defined by the project owner).

---

**BONEL** — *Discover. Understand. Secure.*  
Developed by **MOI_404**.
