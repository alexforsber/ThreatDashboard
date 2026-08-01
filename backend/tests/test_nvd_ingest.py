"""NVD ingestion job: create/update behavior and resilience against
malformed records (a single bad record must not sink the whole batch)."""

import asyncio

from app.models.cve import CVE
from app.scheduler.nvd_ingest import ingest_recent_cves
from tests.conftest import TestingSessionLocal

GOOD_RAW_CVE = {
    "id": "CVE-2026-3001",
    "descriptions": [{"lang": "en", "value": "A buffer overflow."}],
    "metrics": {
        "cvssMetricV31": [{"cvssData": {"baseScore": 7.2, "baseSeverity": "HIGH"}}],
    },
    "configurations": [],
    "published": "2026-01-01T00:00:00.000",
    "lastModified": "2026-01-02T00:00:00.000",
}

# Missing "id" entirely — parse_cve() raises KeyError on this.
MALFORMED_RAW_CVE = {"descriptions": [], "metrics": {}, "configurations": []}


def _fake_nvd_client(records: list[dict]):
    class _FakeClient:
        def __init__(self, api_key: str | None = None) -> None:
            pass

        async def fetch_recent(self, days_back: int = 7) -> list[dict]:
            return records

    return _FakeClient


def test_ingest_recent_cves_creates_new_cve(monkeypatch) -> None:
    monkeypatch.setattr("app.scheduler.nvd_ingest.NVDClient", _fake_nvd_client([GOOD_RAW_CVE]))

    db = TestingSessionLocal()
    count = asyncio.run(ingest_recent_cves(db))
    db.close()

    assert count == 1
    db = TestingSessionLocal()
    cve = db.get(CVE, "CVE-2026-3001")
    assert cve is not None
    assert cve.cvss_score == 7.2
    assert cve.risk_score == 28.8  # (7.2/10)*40, no EPSS/KEV yet
    db.close()


def test_ingest_recent_cves_updates_existing_cve(monkeypatch) -> None:
    db = TestingSessionLocal()
    db.add(CVE(id="CVE-2026-3001", description="stale", cvss_score=1.0))
    db.commit()
    db.close()

    monkeypatch.setattr("app.scheduler.nvd_ingest.NVDClient", _fake_nvd_client([GOOD_RAW_CVE]))

    db = TestingSessionLocal()
    asyncio.run(ingest_recent_cves(db))
    db.close()

    db = TestingSessionLocal()
    cve = db.get(CVE, "CVE-2026-3001")
    assert cve.cvss_score == 7.2
    assert cve.description == "A buffer overflow."
    db.close()


def test_ingest_recent_cves_skips_malformed_record_without_aborting_batch(monkeypatch) -> None:
    monkeypatch.setattr(
        "app.scheduler.nvd_ingest.NVDClient",
        _fake_nvd_client([GOOD_RAW_CVE, MALFORMED_RAW_CVE]),
    )

    db = TestingSessionLocal()
    count = asyncio.run(ingest_recent_cves(db))
    db.close()

    # The malformed record is skipped and logged, not fatal to the batch.
    assert count == 1
    db = TestingSessionLocal()
    assert db.get(CVE, "CVE-2026-3001") is not None
    db.close()
