from fastapi.testclient import TestClient

from app.main import app
from app.models.cve import CVE
from tests.conftest import TestingSessionLocal

client = TestClient(app)


def test_health_returns_ok() -> None:
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["service"] == "threat-dashboard-api"


def test_health_last_ingested_at_null_when_no_report_yet() -> None:
    resp = client.get("/api/v1/health")
    assert resp.json()["last_ingested_at"] is None


def test_health_last_ingested_at_reflects_latest_report() -> None:
    db = TestingSessionLocal()
    db.add(CVE(id="CVE-2026-0001", cvss_severity="HIGH", risk_score=40.0))
    db.commit()
    db.close()

    gen_resp = client.post("/api/v1/admin/reports/generate")
    assert gen_resp.status_code == 200
    generated_at = gen_resp.json()["generated_at"]

    resp = client.get("/api/v1/health")
    assert resp.json()["last_ingested_at"] == generated_at
