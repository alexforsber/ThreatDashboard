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

**The map plots vendor origin, not attack origin.** NVD/KEV/EPSS carry no geographic or live-attack data — a "live attack map" over this data would be fabricated. `app/services/vendor_geo.py` maps a CVE's vendor to that company's HQ country (a small curated table), and the map is explicitly labeled as vendor origin. Rendered as an interactive 3D globe with `react-globe.gl` (Three.js) using free CARTO/OSM-derived imagery — no API key or billing account required, unlike Google Maps.

**Ingestion tolerates malformed records instead of aborting the batch.** A single unexpected NVD payload shape or a bad row in the EPSS CSV used to raise uncaught, discarding every record already parsed in that run (nothing commits until the loop finishes). Each record/row is now parsed inside its own try/except — a malformed one is logged and skipped, not fatal to the other thousands. See `app/scheduler/nvd_ingest.py` and `app/services/epss.py`.

**Ingestion bulk-prefetches existing rows instead of one `SELECT` per record.** `nvd_ingest.py`/`kev_ingest.py` used to call `db.get()` per record — thousands of round-trips per run. Both now fetch every matching existing row in a single `WHERE id IN (...)` query up front and look up against that in memory.

**Indexes on every column the API actually filters or sorts by.** `risk_score` (the default sort), `cvss_severity`, `known_exploited`, `vendor`, `published_at`, `last_modified_at`, `cvss_score`, `epss_score` are all indexed — without them, every paginated/sorted `/cves` request was a full table scan, worsening as ingestion keeps adding rows every 6 hours. Since this project uses `Base.metadata.create_all()` instead of Alembic, adding `index=True` only affects fresh databases; an already-running one needs the equivalent `CREATE INDEX` run by hand once.

**Status colors (severity, KEV, risk tier) always ship with a text label, never color alone.** The four-color status set doesn't fully clear the CVD-safety gate that categorical chart palettes must clear (verified with the data-viz skill's validator) — this is expected for a small reserved status palette and is mitigated by always pairing the color with a label or icon (e.g. the severity badge text, the "⚠ KEV" text), never relying on hue by itself.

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
4. **Milestone 4 (done):** dashboard UI (charts, KPIs, map)
5. **Milestone 5:** daily report generation, AI summaries
6. **Milestone 6:** auth, caching, cloud deployment
