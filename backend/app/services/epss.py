"""Client for the FIRST.org EPSS bulk score feed.

https://www.first.org/epss/

EPSS publishes a fresh score for every scored CVE once a day as a single
gzipped CSV, so a bulk download is far cheaper than per-CVE API calls.
"""

from __future__ import annotations

import csv
import gzip
import io
import logging

import httpx

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

logger = logging.getLogger(__name__)


async def fetch_epss_scores() -> dict[str, float]:
    """Fetch the current EPSS score for every scored CVE, as {cve_id: score}."""
    async with httpx.AsyncClient(timeout=60.0, follow_redirects=True) as client:
        resp = await client.get(EPSS_URL)
        resp.raise_for_status()
        raw = gzip.decompress(resp.content)

    text = raw.decode("utf-8")
    # First line is a comment with the model version and score date.
    lines = [line for line in text.splitlines() if not line.startswith("#")]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))

    scores: dict[str, float] = {}
    for row in reader:
        try:
            scores[row["cve"]] = float(row["epss"])
        except (KeyError, ValueError, TypeError):
            # A stray malformed row (bad float, missing column) shouldn't
            # take down scoring for the other ~350k CVEs in the feed.
            logger.warning("Skipping malformed EPSS row: %s", row)
    return scores
