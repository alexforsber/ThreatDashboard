"""Periodic job: attach EPSS exploit-probability scores to CVEs we track.

Only updates CVEs already in our table — EPSS scores every CVE ever
published (200k+), and we only care about the ones NVD or KEV surfaced.
"""

import logging

from sqlalchemy.orm import Session

from app.models.cve import CVE
from app.services.epss import fetch_epss_scores
from app.services.risk import compute_risk_score

logger = logging.getLogger(__name__)


async def ingest_epss_scores(db: Session) -> int:
    scores = await fetch_epss_scores()

    count = 0
    for cve in db.query(CVE).all():
        score = scores.get(cve.id)
        if score is None:
            continue
        cve.epss_score = score
        cve.risk_score = compute_risk_score(cve.cvss_score, score, cve.known_exploited)
        count += 1

    db.commit()
    logger.info("EPSS ingestion: updated scores for %d CVEs", count)
    return count
