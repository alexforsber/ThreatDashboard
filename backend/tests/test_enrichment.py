"""KEV and EPSS ingestion, run synchronously against a fake feed response."""

import asyncio

from app.models.cve import CVE
from app.scheduler.epss_ingest import ingest_epss_scores
from app.scheduler.kev_ingest import ingest_kev_catalog
from tests.conftest import TestingSessionLocal

FAKE_KEV_ENTRIES = [
    {
        "cveID": "CVE-2026-0001",
        "vendorProject": "Microsoft",
        "product": "Windows",
        "shortDescription": "Actively exploited RCE",
    }
]

FAKE_EPSS_SCORES = {"CVE-2026-0001": 0.87, "CVE-2026-0002": 0.10}


def _seed(cve_id: str = "CVE-2026-0001", **overrides) -> None:
    defaults = {
        "id": cve_id,
        "description": "Seed record",
        "cvss_score": 7.5,
        "cvss_severity": "HIGH",
    }
    defaults.update(overrides)
    db = TestingSessionLocal()
    db.add(CVE(**defaults))
    db.commit()
    db.close()


def test_kev_ingest_creates_missing_cve(monkeypatch) -> None:
    async def fake_fetch() -> list[dict]:
        return FAKE_KEV_ENTRIES

    monkeypatch.setattr("app.scheduler.kev_ingest.fetch_kev_catalog", fake_fetch)

    db = TestingSessionLocal()
    count = asyncio.run(ingest_kev_catalog(db))
    db.close()

    assert count == 1
    db = TestingSessionLocal()
    cve = db.get(CVE, "CVE-2026-0001")
    assert cve is not None
    assert cve.known_exploited is True
    assert cve.risk_score == 20.0  # no CVSS/EPSS yet, just the KEV bonus
    db.close()


def test_kev_ingest_updates_existing_cve(monkeypatch) -> None:
    _seed("CVE-2026-0001", cvss_score=8.0)

    async def fake_fetch() -> list[dict]:
        return FAKE_KEV_ENTRIES

    monkeypatch.setattr("app.scheduler.kev_ingest.fetch_kev_catalog", fake_fetch)

    db = TestingSessionLocal()
    asyncio.run(ingest_kev_catalog(db))
    db.close()

    db = TestingSessionLocal()
    cve = db.get(CVE, "CVE-2026-0001")
    assert cve.known_exploited is True
    assert cve.cvss_score == 8.0  # untouched by KEV ingest
    assert cve.risk_score == 52.0  # (8/10)*40 + 20
    db.close()


def test_epss_ingest_only_updates_tracked_cves(monkeypatch) -> None:
    _seed("CVE-2026-0001", cvss_score=6.0)

    async def fake_fetch() -> dict[str, float]:
        return FAKE_EPSS_SCORES

    monkeypatch.setattr("app.scheduler.epss_ingest.fetch_epss_scores", fake_fetch)

    db = TestingSessionLocal()
    count = asyncio.run(ingest_epss_scores(db))
    db.close()

    assert count == 1  # CVE-2026-0002 isn't in our DB, so it's skipped
    db = TestingSessionLocal()
    cve = db.get(CVE, "CVE-2026-0001")
    assert cve.epss_score == 0.87
    assert cve.risk_score == 58.8  # (6/10)*40 + 0.87*40
    db.close()
