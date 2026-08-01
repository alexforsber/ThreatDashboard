from app.models.cve import CVE
from tests.conftest import TestingSessionLocal


def _seed(cve_id: str = "CVE-2026-0001", **overrides) -> None:
    defaults = {
        "id": cve_id,
        "description": "A critical remote code execution flaw",
        "cvss_score": 9.8,
        "cvss_severity": "CRITICAL",
        "vendor": "Microsoft",
        "product": "Windows",
        "known_exploited": True,
    }
    defaults.update(overrides)
    db = TestingSessionLocal()
    db.add(CVE(**defaults))
    db.commit()
    db.close()


def test_list_cves_empty(client) -> None:
    resp = client.get("/api/v1/cves")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 0
    assert body["items"] == []


def test_list_cves_returns_seeded_record(client) -> None:
    _seed()
    resp = client.get("/api/v1/cves")
    body = resp.json()
    assert body["total"] == 1
    assert body["items"][0]["id"] == "CVE-2026-0001"


def test_list_cves_filters_by_vendor(client) -> None:
    _seed("CVE-2026-0001", vendor="Microsoft")
    _seed("CVE-2026-0002", vendor="Cisco")
    resp = client.get("/api/v1/cves", params={"vendor": "cisco"})
    body = resp.json()
    assert body["total"] == 1
    assert body["items"][0]["vendor"] == "Cisco"


def test_list_cves_filters_by_vendor_substring(client) -> None:
    _seed("CVE-2026-0001", vendor="Microsoft")
    _seed("CVE-2026-0002", vendor="Cisco")
    resp = client.get("/api/v1/cves", params={"vendor": "cro"})  # substring of "Microsoft"
    body = resp.json()
    assert body["total"] == 1
    assert body["items"][0]["vendor"] == "Microsoft"


def test_list_cves_filters_by_known_exploited(client) -> None:
    _seed("CVE-2026-0001", known_exploited=True)
    _seed("CVE-2026-0002", known_exploited=False)
    resp = client.get("/api/v1/cves", params={"known_exploited": True})
    body = resp.json()
    assert body["total"] == 1
    assert body["items"][0]["id"] == "CVE-2026-0001"


def test_list_cves_search_matches_description(client) -> None:
    _seed("CVE-2026-0001", description="Buffer overflow in parser")
    _seed("CVE-2026-0002", description="SQL injection in login form")
    resp = client.get("/api/v1/cves", params={"search": "injection"})
    body = resp.json()
    assert body["total"] == 1
    assert body["items"][0]["id"] == "CVE-2026-0002"


def test_get_cve_by_id(client) -> None:
    _seed()
    resp = client.get("/api/v1/cves/CVE-2026-0001")
    assert resp.status_code == 200
    assert resp.json()["cvss_severity"] == "CRITICAL"


def test_get_cve_not_found(client) -> None:
    resp = client.get("/api/v1/cves/CVE-9999-9999")
    assert resp.status_code == 404
