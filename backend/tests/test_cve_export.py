"""CSV export of the CVE table: headers, filters, and content."""

from app.models.cve import CVE
from tests.conftest import TestingSessionLocal


def _seed(cve_id: str, **overrides) -> None:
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


def test_export_cves_returns_csv(client) -> None:
    _seed(
        "CVE-2026-0001",
        vendor="Microsoft",
        cvss_severity="CRITICAL",
        known_exploited=True,
        risk_score=95.0,
    )
    _seed("CVE-2026-0002", vendor="Cisco", cvss_severity="LOW", risk_score=10.0)

    resp = client.get("/api/v1/cves/export")
    assert resp.status_code == 200
    assert "text/csv" in resp.headers["content-type"]
    assert "attachment" in resp.headers["content-disposition"]

    lines = resp.text.strip().splitlines()
    assert lines[0].startswith("CVE ID,")
    assert len(lines) == 3  # header + 2 rows
    # Default sort is risk_score desc, so the higher-risk CVE comes first.
    assert "CVE-2026-0001" in lines[1]


def test_export_cves_respects_filters(client) -> None:
    _seed("CVE-2026-0001", vendor="Microsoft", known_exploited=True, risk_score=95.0)
    _seed("CVE-2026-0002", vendor="Cisco", known_exploited=False, risk_score=10.0)

    resp = client.get("/api/v1/cves/export", params={"known_exploited": True})
    lines = resp.text.strip().splitlines()
    assert len(lines) == 2  # header + 1 matching row
    assert "CVE-2026-0001" in lines[1]
    assert "CVE-2026-0002" not in resp.text
