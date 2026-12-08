# BONEL Architecture (MVP)

## Overview

BONEL is a modular pipeline that transforms raw network scan data into typed
security data, persisted locally and exposed through a CLI and an HTTP API.

## MVP Pipeline

```text
Target (authorized)
   -> Target resolution (IP/CIDR/hostname)   backend/core/targets.py
   -> Discovery (native TCP probes)          backend/core/discovery.py
   -> Port scan (asyncio TCP connect)        backend/core/engine.py
   -> Service fingerprinting (banners)       backend/core/fingerprint.py
   -> ScanResult (Pydantic)                  backend/models.py
   -> JSON artifact (atomic write)           backend/utils/io.py
   -> AI Analysis (Ollama / Qwen3, optional) backend/ai/analyzer.py
   -> PDF Report (optional)                  backend/core/report_engine.py
   -> SQLite persistence                     backend/database/
```

No external scanner binary is invoked. The engine is pure Python and uses
non-privileged TCP connect probes, so it does not require root.

## Components

| Layer | Module | Responsibility |
|---|---|---|
| Entry point | `bonel.py` | Argument parsing and dispatch only |
| CLI | `backend/cli/` | Banner, Rich display, command handlers |
| Core | `backend/core/scanner.py` | Scan orchestration, typed result assembly |
| Core | `backend/core/targets.py` | IP/CIDR expansion, DNS resolution, ARP lookup |
| Core | `backend/core/discovery.py` | Native TCP host discovery |
| Core | `backend/core/engine.py` | Async port scanning and host orchestration |
| Core | `backend/core/fingerprint.py` | Banner parsing, TLS and protocol probes |
| Core | `backend/core/ports.py` | Profiles and port-spec parsing |
| Core | `backend/core/report_engine.py` | PDF report generation |
| Models | `backend/models.py` | `ScanResult`, `HostInfo`, `PortInfo`, `ServiceInfo`, ... |
| AI | `backend/ai/` | Ollama client, prompts, analysis orchestration |
| Persistence | `backend/database/` | SQLAlchemy models (`scans`, `hosts`, `services`), repositories, session |
| API | `backend/api/` | Request/response schemas and `/scans` routes |
| Utils | `backend/utils/` | Atomic IO, logging, target/port validation |

`backend/core/nmap_parser.py` remains available as an optional legacy importer
for existing Nmap XML files, but the BONEL pipeline never calls Nmap.

## Data Model

```text
ScanResult
├── bonel: BonelMeta
├── scan_id: int | None          # set after persistence
├── target, profile, ports
├── started_at, finished_at
├── discovery: DiscoveryResult
├── scan_info: ScanInfo
├── summary: ScanSummary
├── hosts: list[HostInfo]
│   └── ports: list[PortInfo]
│       └── service: ServiceInfo
├── ai_analysis: AiAnalysis
└── artifacts: Artifacts
```

All stages exchange these typed models; `model_dump()` produces the JSON
artifact. Persistence creates one `scans` row, child `hosts` rows and child
`services` rows (one per observed port).

## Interfaces

### CLI

```bash
python bonel.py scan --target <target> [--profile quick|standard|deep]
python bonel.py history [--limit N]
```

### HTTP API

Synchronous MVP (a request blocks until the native engine finishes):

- `GET /health`
- `POST /scans`
- `GET /scans?limit=&offset=`
- `GET /scans/{id}`

## Design Principles

- **Separation of concerns**: entry point, presentation, orchestration, parsing,
  persistence and API are separate layers.
- **Evidence-first**: factual data comes from scanners/sources, not the LLM.
- **Typed boundaries**: Pydantic models are the contract between modules.
- **Safety**: authorized-target checks, conservative defaults, validation.
- **Fail closed**: `/scans` API routes require `X-API-Key`; without a configured
  `BONEL_API_KEY` they refuse requests (503) instead of exposing a scanner.
- **Rate limiting**: persistent minimum delay between real scans
  (`BONEL_MIN_SCAN_INTERVAL`), shared by CLI and API; API returns 429.
- **Resilience**: optional AI/PDF dependencies degrade gracefully; JSON writes
  are atomic; persistence failures never break a scan.
- **Extensibility**: vulnerability and risk engines can consume `ScanResult`
  without touching the transport layers.

## Planned Evolution

- Service normalization and confidence scoring (Phase 2)
- Vulnerability intelligence (NVD/OSV/CISA KEV) (Phase 3)
- Structured AI findings validated by schema (Phase 4)
- Risk scoring and remediation engine (Phases 5-6)
- Asynchronous scan jobs and React dashboard (Phase 7)
- UDP scanning, adaptive timing, OS fingerprinting and continuous monitoring (Phase 8)
