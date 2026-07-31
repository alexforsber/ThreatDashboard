# Threat Dashboard

A cyber threat intelligence dashboard that aggregates public data — NIST NVD, CISA KEV, MITRE ATT&CK, and FIRST EPSS — to help analysts and policymakers understand the current threat landscape.

**Stack:** FastAPI · SQLAlchemy · PostgreSQL · React · TypeScript · Tailwind CSS · Recharts · Leaflet · Docker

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

## Documentation

- [Architecture and design decisions](docs/architecture.md)

## Data sources

All data comes from reputable public sources: [NIST NVD](https://nvd.nist.gov/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [MITRE ATT&CK](https://attack.mitre.org/), and [FIRST EPSS](https://www.first.org/epss/).

## Status

Milestone 4 complete: full dashboard UI — KPIs, Top Threats panel, searchable/filterable CVE table, historical trend and top-vendor charts, and a vendor-origin map. See the [roadmap](docs/architecture.md#roadmap).
