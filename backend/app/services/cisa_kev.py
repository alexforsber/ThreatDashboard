"""Client for the CISA Known Exploited Vulnerabilities (KEV) catalog.

https://www.cisa.gov/known-exploited-vulnerabilities-catalog
"""

from __future__ import annotations

from typing import Any

import httpx

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


async def fetch_kev_catalog() -> list[dict[str, Any]]:
    """Fetch the full KEV catalog. It's a single JSON file — no pagination or auth."""
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.get(KEV_URL)
        resp.raise_for_status()
        data = resp.json()
    return data.get("vulnerabilities", [])
