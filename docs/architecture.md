# Architecture

## Overview

The Threat Dashboard aggregates public cyber threat intelligence (NIST NVD, CISA KEV, MITRE ATT&CK, FIRST EPSS, vendor advisories) into a single web application for analysts and policymakers.

```
┌──────────────┐      HTTP/JSON      ┌──────────────┐      SQL       ┌──────────────┐
│   React SPA  │ ──────────────────▶ │  FastAPI API │ ─────────────▶ │  PostgreSQL  │
│ (TypeScript) │ ◀────────────────── │   (Python)   │ ◀───────────── │              │
└──────────────┘                     └──────┬───────┘                └──────────────┘
                                            │
                                     ┌──────▼───────┐
                                     │  Ingestion   │  scheduled jobs pull from
                                     │   services   │  NVD, CISA KEV, EPSS, etc.
                                     └──────────────┘
```

## Key decisions and why

**FastAPI over Flask/Django.** Automatic OpenAPI docs (`/docs`), Pydantic validation, and async support for concurrent calls to external feeds. Django's admin and ORM are more than we need; SQLAlchemy gives finer control.

**PostgreSQL over SQLite/Mongo.** Threat data is relational (CVEs → vendors → products → advisories) and benefits from real indexing, JSONB for raw feed payloads, and date-range queries for trend charts.

**Ingestion as separate services, not inline in routes.** API responses read from our database; scheduled jobs (`app/scheduler/`) write to it. This keeps the API fast, makes us resilient to upstream outages, and respects external rate limits.

**Composite risk score over raw CVSS.** CVSS alone overrates CVEs that are severe but never attacked; EPSS alone underrates old CVEs being actively exploited today. `risk_score` blends CVSS (40%) and EPSS (40%) with a flat +20 bonus for CISA KEV membership, so confirmed in-the-wild exploitation always ranks a CVE highly regardless of its other scores. See `app/services/risk.py`.

**Ingestion runs NVD → KEV → EPSS, in that order.** KEV enriches CVEs NVD already pulled in and backfills any KEV-listed CVE NVD's recency window missed. EPSS runs last so risk scores reflect the freshest data from the same run. See `app/scheduler/pipeline.py`.

**A dev proxy instead of hardcoded API URLs.** Vite proxies `/api` to the backend in development, so the frontend code contains no environment-specific URLs.

**CORS restricted to the frontend origin.** Configured via `CORS_ORIGINS`, not `*`.

## Repository layout

- `backend/app/api/` — HTTP routes only; no business logic
- `backend/app/services/` — external feed clients (NVD, KEV, EPSS)
- `backend/app/scheduler/` — periodic refresh jobs
- `backend/app/models/` — SQLAlchemy ORM models
- `backend/app/database/` — engine/session management
- `frontend/src/lib/` — API client and shared utilities
- `frontend/src/components/` — reusable UI components

## Roadmap

1. **Milestone 1 (done):** scaffold, health check, Docker, CI, tests
2. **Milestone 2 (done):** NVD ingestion service + CVE list/search endpoints
3. **Milestone 3 (done):** CISA KEV + EPSS enrichment, custom risk score
4. **Milestone 4:** dashboard UI (charts, KPIs, map)
5. **Milestone 5:** daily report generation, AI summaries
6. **Milestone 6:** auth, caching, cloud deployment
