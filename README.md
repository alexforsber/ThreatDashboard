# Threat Dashboard

A cyber threat intelligence dashboard that aggregates public data — NIST NVD, CISA KEV, MITRE ATT&CK, and FIRST EPSS — to help analysts and policymakers understand the current threat landscape.

**Stack:** FastAPI · SQLAlchemy · PostgreSQL · React · TypeScript · Tailwind CSS · Recharts · react-globe.gl (Three.js) · Docker

## Quickstart (Docker)

```bash
docker compose up --build
```

- Frontend: http://localhost:5173
- API docs (Swagger): http://localhost:8000/docs
- Health check: http://localhost:8000/api/v1/health

## Local development

**Backend**

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload
```

**Frontend**

```bash
cd frontend
npm install
npm run dev
```

The Vite dev server proxies `/api` requests to the backend on port 8000.

**Tests and linting**

```bash
cd backend
ruff check .
pytest
```

## Configuration

All optional — the app runs with sensible defaults with none of these set. Set via environment variables (or a `backend/.env` file).

| Variable | Default | Effect |
|---|---|---|
| `NVD_API_KEY` | unset | Raises the NVD ingestion rate limit from 5 to 50 requests/30s. |
| `ANTHROPIC_API_KEY` | unset | Daily briefing summaries switch from the built-in template to a real Claude-written summary. |
| `ADMIN_API_KEY` | unset | Requires a matching `X-Admin-Api-Key` header on `/admin/*` routes (ingestion triggers, manual report generation). Leave unset for local dev; **set this before exposing the API beyond localhost.** |

## Documentation

- [Architecture and design decisions](docs/architecture.md)

## Data sources

All data comes from reputable public sources: [NIST NVD](https://nvd.nist.gov/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [MITRE ATT&CK](https://attack.mitre.org/), and [FIRST EPSS](https://www.first.org/epss/).

## Status

Milestone 5 complete: daily threat briefing — an auto-generated summary card regenerated every ingestion run, with Markdown export and an AI-summary seam ready for an Anthropic API key. Since then: a data-freshness signal, CSV export, an optional admin API key guard, and a fix for a UTC timestamp-parsing bug that silently shifted every displayed time for non-UTC viewers. See the [roadmap](docs/architecture.md#roadmap).
