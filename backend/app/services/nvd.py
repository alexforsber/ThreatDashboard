"""Client for the NIST NVD CVE 2.0 API, plus response parsing.

https://nvd.nist.gov/developers/vulnerabilities
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 200

# Public rate limit is 5 req/30s; an API key raises that to 50 req/30s.
_DELAY_NO_KEY = 6.0
_DELAY_WITH_KEY = 0.7


class NVDClient:
    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key

    def _headers(self) -> dict[str, str]:
        return {"apiKey": self.api_key} if self.api_key else {}

    async def fetch_recent(self, days_back: int = 7) -> list[dict[str, Any]]:
        """Fetch raw CVE records last modified within the past `days_back` days."""
        end = datetime.now(UTC)
        start = end - timedelta(days=days_back)
        base_params = {
            "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": PAGE_SIZE,
        }

        records: list[dict[str, Any]] = []
        start_index = 0
        delay = _DELAY_WITH_KEY if self.api_key else _DELAY_NO_KEY

        async with httpx.AsyncClient(timeout=30.0) as client:
            while True:
                resp = await client.get(
                    NVD_BASE_URL,
                    params={**base_params, "startIndex": start_index},
                    headers=self._headers(),
                )
                resp.raise_for_status()
                data = resp.json()
                vulns = data.get("vulnerabilities", [])
                records.extend(v["cve"] for v in vulns if "cve" in v)

                total = data.get("totalResults", 0)
                start_index += PAGE_SIZE
                if start_index >= total or not vulns:
                    break
                await asyncio.sleep(delay)

        return records


def parse_cve(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a raw NVD CVE record into our CVE model's fields."""
    descriptions = raw.get("descriptions", [])
    description = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")

    cvss_score, cvss_severity = _extract_cvss(raw.get("metrics", {}))
    vendor, product = _extract_vendor_product(raw.get("configurations", []))

    return {
        "id": raw["id"],
        "description": description,
        "cvss_score": cvss_score,
        "cvss_severity": cvss_severity,
        "vendor": vendor,
        "product": product,
        "published_at": _parse_dt(raw.get("published")),
        "last_modified_at": _parse_dt(raw.get("lastModified")),
    }


def _extract_cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None]:
    """Prefer the newest CVSS version available; NVD doesn't backfill older CVEs."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0]["cvssData"]
            severity = data.get("baseSeverity") or entries[0].get("baseSeverity")
            return data.get("baseScore"), severity
    return None, None


def _extract_vendor_product(configurations: list[dict[str, Any]]) -> tuple[str | None, str | None]:
    """Pull vendor/product from the first vulnerable CPE match, e.g.
    cpe:2.3:a:microsoft:windows_10:...  ->  ("Microsoft", "Windows 10")
    """
    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable", True):
                    continue
                parts = match.get("criteria", "").split(":")
                if len(parts) > 4 and parts[3] and parts[4]:
                    vendor = parts[3].replace("_", " ").title()
                    product = parts[4].replace("_", " ").title()
                    return vendor, product
    return None, None


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value)
