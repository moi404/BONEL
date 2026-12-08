# Installation (BONEL MVP)

## Prerequisites

- Linux (recommended: Kali/Ubuntu)
- Python 3.10+
- (Optional, for AI analysis) Ollama installed and running

BONEL uses its own Python/asyncio TCP engine: no Nmap installation is needed.

## 1. System dependencies

### Debian / Ubuntu / Kali
```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
```

### Ollama (optional for `--no-ai` mode)
Install Ollama from the official instructions, then pull a model:

```bash
ollama pull qwen3:8b
ollama serve
```

## 2. Project setup

```bash
cd /path/to/BONEL
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```

Optional dependency sets:

```bash
pip install -r requirements-dev.txt   # pytest + ruff
pip install -r requirements-web.txt   # FastAPI + PostgreSQL driver (phase 7+)
```

> `reportlab` is part of the MVP requirements, but BONEL degrades gracefully:
> if it is missing, the scan and JSON export still work and the PDF step is
> skipped with an explicit message. Use `--no-report` to skip it on purpose.

> All `.env` variables use the `BONEL_` prefix (e.g. `BONEL_SCAN_TIMEOUT`).
> Relative paths are resolved from the project root, whatever the launcher's
> current directory.

## 3. Verify

```bash
python bonel.py --help
python bonel.py history
python bonel.py scan --target 127.0.0.1 --profile quick --dry-run
```

The SQLite database (`data/bonel.db`) and its tables are created automatically
on the first scan or API start.

## 4. Optional: run the API

```bash
pip install -r requirements-web.txt

# Required for /scans routes (the API refuses them without a key)
export BONEL_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"

uvicorn backend.main:app --reload
```

Then open <http://localhost:8000/docs> and send `X-API-Key` with scan requests.

## 5. Run a local test (authorized)

```bash
python bonel.py scan --target 127.0.0.1 --no-ai
```

This validates the scan + JSON + PDF pipeline without requiring Ollama.
