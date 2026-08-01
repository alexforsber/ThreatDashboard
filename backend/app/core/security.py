"""Guard for the /admin/* routes.

Optional by design: with no ADMIN_API_KEY set, admin routes stay open,
matching today's zero-config local/demo setup. Setting it turns on a
shared-secret check — the minimum viable protection against an anonymous
caller triggering ingestion jobs or report regeneration on a publicly
reachable deployment. Full user auth (accounts, roles, sessions) is
Milestone 6; this is the stopgap that makes it reasonable to expose the
admin routes at all before that lands.
"""

import hmac

from fastapi import Header, HTTPException

from app.core.config import get_settings


def require_admin(x_admin_api_key: str | None = Header(default=None)) -> None:
    settings = get_settings()
    if settings.admin_api_key is None:
        return

    if x_admin_api_key is None or not hmac.compare_digest(
        x_admin_api_key, settings.admin_api_key
    ):
        raise HTTPException(status_code=401, detail="Missing or invalid admin API key")
