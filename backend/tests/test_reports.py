"""Daily report generation: summary text, upsert behavior, and API endpoints."""

import asyncio

from app.models.cve import CVE
from app.models.daily_report import DailyReport
from app.scheduler.report_generator import generate_daily_report
from app.services.summary import generate_summary
from tests.conftest import TestingSessionLocal


def _seed_cve(cve_id: str, **overrides) -> None:
    defaults = {
        "id": cve_id,
        "description": "Seed record",
        "cvss_score": 7.5,
        "cvss_severity": "HIGH",
        "vendor": "Acme",
        "product": "Widget",
        "known_exploited": False,
        "risk_score": 30.0,
    }
    defaults.update(overrides)
    db = TestingSessionLocal()
    db.add(CVE(**defaults))
    db.commit()
    db.close()


def test_generate_summary_template_mentions_top_threat() -> None:
    threats = [
        CVE(
            id="CVE-2026-0001",
            vendor="Microsoft",
            product="Windows",
            risk_score=92.0,
            known_exploited=True,
        ),
        CVE(
            id="CVE-2026-0002",
            vendor="Cisco",
            product="IOS",
            risk_score=61.0,
            known_exploited=False,
        ),
    ]
    text, is_ai = generate_summary(
        total_cves=10, critical_count=3, known_exploited_count=1, top_threats=threats
    )

    assert is_ai is False
    assert "CVE-2026-0001" in text
    assert "10" in text
    assert "CVE-2026-0002" in text  # runner-up listed


def test_generate_summary_template_handles_no_threats() -> None:
    text, is_ai = generate_summary(
        total_cves=0, critical_count=0, known_exploited_count=0, top_threats=[]
    )
    assert is_ai is False
    assert "0" in text


def test_generate_daily_report_creates_row() -> None:
    _seed_cve("CVE-2026-0001", cvss_severity="CRITICAL", known_exploited=True, risk_score=95.0)
    _seed_cve("CVE-2026-0002", cvss_severity="HIGH", risk_score=40.0)

    db = TestingSessionLocal()
    asyncio.run(generate_daily_report(db))
    db.close()

    db = TestingSessionLocal()
    reports = db.query(DailyReport).all()
    assert len(reports) == 1
    report = reports[0]
    assert report.total_cves == 2
    assert report.critical_count == 1
    assert report.known_exploited_count == 1
    assert report.top_threat_ids.split(",")[0] == "CVE-2026-0001"
    db.close()


def test_generate_daily_report_upserts_same_day() -> None:
    _seed_cve("CVE-2026-0001", cvss_severity="CRITICAL", known_exploited=True, risk_score=95.0)

    db = TestingSessionLocal()
    asyncio.run(generate_daily_report(db))
    db.close()

    _seed_cve("CVE-2026-0002", cvss_severity="HIGH", risk_score=40.0)

    db = TestingSessionLocal()
    asyncio.run(generate_daily_report(db))
    db.close()

    db = TestingSessionLocal()
    assert db.query(DailyReport).count() == 1
    report = db.query(DailyReport).first()
    assert report.total_cves == 2
    db.close()


def test_reports_latest_returns_404_when_none(client) -> None:
    resp = client.get("/api/v1/reports/latest")
    assert resp.status_code == 404


def test_admin_generate_and_fetch_report(client) -> None:
    _seed_cve(
        "CVE-2026-0001",
        cvss_severity="CRITICAL",
        known_exploited=True,
        risk_score=95.0,
        vendor="Microsoft",
        product="Windows",
    )

    resp = client.post("/api/v1/admin/reports/generate")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total_cves"] == 1
    assert body["top_threats"][0]["id"] == "CVE-2026-0001"

    latest = client.get("/api/v1/reports/latest")
    assert latest.status_code == 200
    assert latest.json()["report_date"] == body["report_date"]

    by_date = client.get(f"/api/v1/reports/{body['report_date']}")
    assert by_date.status_code == 200

    bad_date = client.get("/api/v1/reports/not-a-date")
    assert bad_date.status_code == 400

    missing_date = client.get("/api/v1/reports/2000-01-01")
    assert missing_date.status_code == 404

    md = client.get(f"/api/v1/reports/{body['report_date']}/markdown")
    assert md.status_code == 200
    assert "text/markdown" in md.headers["content-type"]
    assert "CVE-2026-0001" in md.text


def test_admin_ingest_all_regenerates_the_report(client, monkeypatch) -> None:
    """A manual full-ingest trigger should refresh the briefing too, the
    same as the scheduled job — not just leave it stale until next cycle."""

    class _FakeNVDClient:
        def __init__(self, api_key: str | None = None) -> None:
            pass

        async def fetch_recent(self, days_back: int = 7) -> list[dict]:
            return []

    async def fake_kev() -> list[dict]:
        return []

    async def fake_epss() -> dict[str, float]:
        return {}

    monkeypatch.setattr("app.scheduler.nvd_ingest.NVDClient", _FakeNVDClient)
    monkeypatch.setattr("app.scheduler.kev_ingest.fetch_kev_catalog", fake_kev)
    monkeypatch.setattr("app.scheduler.epss_ingest.fetch_epss_scores", fake_epss)

    resp = client.post("/api/v1/admin/ingest/all")
    assert resp.status_code == 200

    db = TestingSessionLocal()
    assert db.query(DailyReport).count() == 1
    db.close()
