# Autonomous Security Validation Platform

Go + PostgreSQL orchestration layer for allowlisted scanners, normalized findings, and (later) ADK/OpenAI triage.

**Phase 1 (current):** foundation + **mock scanner** ingest pipeline. No real network scans, no UI, no ADK yet.

## Prerequisites

- Go 1.22+ (tested with 1.26)
- Docker / Docker Compose

## Quick start (Phase 1)

```bash
# 1. Env
cp .env.example .env
# Optional later: set OPENAI_API_KEY for Phase 6 agents

# 2. Postgres
docker compose up -d

# 3. Migrations
go run ./cmd/migrate -direction up

# 4. Mock ingest smoke run (enqueue → SKIP LOCKED claim → mock scan → normalize → upsert)
go run ./cmd/scanner -target 10.10.10.50 -profile safe
```

Expected CLI JSON summary includes non-zero `assets`, `services`, `endpoints`, `findings`, plus a `scanner_run_id`.

### Verify rows in Postgres

```bash
docker compose exec postgres psql -U scanner -d scanner -c \
  "SELECT count(*) AS assets FROM assets; SELECT count(*) AS findings FROM findings; SELECT count(*) AS raw FROM raw_scanner_results;"
```

### Claim an existing pending job

```bash
# After inserting a pending mock_scan job (or leaving one failed/requeued):
go run ./cmd/scanner -claim -worker local-1
```

## Layout

```
cmd/migrate     SQL migrator (schema_migrations + up/down)
cmd/scanner     Phase 1 smoke CLI (mock ingest)
cmd/api         stub (Phase 8)
cmd/worker      stub (Phase 2+)
cmd/agent       stub (Phase 6)
internal/
  config/       .env / env loading
  domain/       Asset, NetworkService, Finding, Job, …
  scanners/     iface + mock (+ nmap/httpx/nuclei later)
  repository/   interfaces + postgres (incl. SKIP LOCKED claim)
  application/  normalization + ingest pipeline
migrations/     001_init.up.sql / .down.sql
```

## Configuration

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | Postgres DSN (required) |
| `DEFAULT_SCAN_PROFILE` | `passive` / `safe` / `deep` / `lab-validation` |
| `OPENAI_API_KEY` | Required only when agent binaries start (Phase 6) |
| `OPENAI_MODEL` | Default `gpt-4o-mini` |
| `API_ADDR` / `WEB_ORIGIN` | Reserved for API + UI |

`.env` is gitignored; commit `.env.example` only.

## Phase roadmap (short)

1. **Foundation + mock ingest** ← you are here  
2. Nmap + httpx  
3. Nuclei findings  
4. CVE/EPSS/KEV enrichment  
5. Deterministic risk scoring  
6. ADK agents on OpenAI  
7. Policies / scheduler / Telegram  
8. React/Vite UI (my-estate pattern)  
9. Validation results  

## Safety

Only use against authorized lab targets. Scanner adapters accept typed requests + allowlisted profiles only—no free-form argv from agents.
