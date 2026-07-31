from datetime import UTC, datetime, timedelta

from app.models.cve import CVE
from tests.conftest import TestingSessionLocal


def _seed(cve_id: str, **overrides) -> None:
    defaults = {
        "id": cve_id,
        "description": "Seed record",
        "cvss_score": 5.0,
        "cvss_severity": "MEDIUM",
        "vendor": None,
        "known_exploited": False,
        "risk_score": 20.0,
        "published_at": datetime.now(UTC),
    }
    defaults.update(overrides)
    db = TestingSessionLocal()
    db.add(CVE(**defaults))
    db.commit()
    db.close()


def test_stats_summary_counts_by_severity(client) -> None:
    _seed("CVE-2026-0001", cvss_severity="CRITICAL", known_exploited=True)
    _seed("CVE-2026-0002", cvss_severity="HIGH")
    _seed("CVE-2026-0003", cvss_severity="LOW")

    resp = client.get("/api/v1/stats/summary")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total_cves"] == 3
    assert body["known_exploited_count"] == 1
    assert body["critical_count"] == 1
    assert body["high_count"] == 1
    assert body["low_count"] == 1
    assert body["medium_count"] == 0


def test_stats_summary_added_last_7_days_excludes_old(client) -> None:
    old = datetime.now(UTC) - timedelta(days=30)
    _seed("CVE-2026-0001", published_at=old)
    _seed("CVE-2026-0002", published_at=datetime.now(UTC))

    resp = client.get("/api/v1/stats/summary")
    assert resp.json()["added_last_7_days"] == 1


def test_stats_timeline_buckets_by_day(client) -> None:
    today = datetime.now(UTC)
    _seed("CVE-2026-0001", published_at=today)
    _seed("CVE-2026-0002", published_at=today)

    resp = client.get("/api/v1/stats/timeline", params={"days": 30})
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert len(items) == 1
    assert items[0]["count"] == 2


def test_stats_top_vendors_orders_by_count(client) -> None:
    _seed("CVE-2026-0001", vendor="Microsoft")
    _seed("CVE-2026-0002", vendor="Microsoft")
    _seed("CVE-2026-0003", vendor="Cisco")

    resp = client.get("/api/v1/stats/top-vendors")
    items = resp.json()["items"]
    assert items[0]["vendor"] == "Microsoft"
    assert items[0]["count"] == 2
    assert items[1]["vendor"] == "Cisco"
    assert items[1]["count"] == 1


def test_stats_vendor_geo_groups_by_country(client) -> None:
    _seed("CVE-2026-0001", vendor="Microsoft", risk_score=40.0)
    _seed("CVE-2026-0002", vendor="Cisco", risk_score=60.0)
    _seed("CVE-2026-0003", vendor="Some Unknown Vendor Inc")  # excluded, unmapped

    resp = client.get("/api/v1/stats/vendor-geo")
    items = resp.json()["items"]
    assert len(items) == 1  # both Microsoft and Cisco map to United States
    us = items[0]
    assert us["country"] == "United States"
    assert us["cve_count"] == 2
    assert us["avg_risk_score"] == 50.0
