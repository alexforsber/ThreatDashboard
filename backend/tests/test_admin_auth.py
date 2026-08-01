"""The optional ADMIN_API_KEY guard on /admin/* routes: open when unset
(today's default), rejecting when set without a matching header."""

from app.core.config import Settings


def _settings_with_admin_key(key: str) -> Settings:
    return Settings(admin_api_key=key)


def test_admin_route_open_by_default(client) -> None:
    resp = client.post("/api/v1/admin/reports/generate")
    assert resp.status_code == 200


def test_admin_route_blocked_when_key_configured_and_missing(client, monkeypatch) -> None:
    monkeypatch.setattr(
        "app.core.security.get_settings", lambda: _settings_with_admin_key("secret123")
    )
    resp = client.post("/api/v1/admin/reports/generate")
    assert resp.status_code == 401


def test_admin_route_blocked_when_key_wrong(client, monkeypatch) -> None:
    monkeypatch.setattr(
        "app.core.security.get_settings", lambda: _settings_with_admin_key("secret123")
    )
    resp = client.post(
        "/api/v1/admin/reports/generate", headers={"X-Admin-Api-Key": "wrong"}
    )
    assert resp.status_code == 401


def test_admin_route_allowed_with_correct_key(client, monkeypatch) -> None:
    monkeypatch.setattr(
        "app.core.security.get_settings", lambda: _settings_with_admin_key("secret123")
    )
    resp = client.post(
        "/api/v1/admin/reports/generate", headers={"X-Admin-Api-Key": "secret123"}
    )
    assert resp.status_code == 200


def test_non_admin_routes_unaffected_by_admin_key(client, monkeypatch) -> None:
    monkeypatch.setattr(
        "app.core.security.get_settings", lambda: _settings_with_admin_key("secret123")
    )
    resp = client.get("/api/v1/cves")
    assert resp.status_code == 200
