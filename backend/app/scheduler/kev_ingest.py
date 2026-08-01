"""Periodic job: mark CVEs on the CISA KEV catalog as known exploited.

Runs after NVD ingestion so it can enrich CVEs already pulled in, and
creates a minimal CVE row for any KEV-listed CVE that NVD's recency
window missed — KEV membership is too high-signal to drop.
"""

import logging

from sqlalchemy.orm import Session

from app.models.cve import CVE
from app.services.cisa_kev import fetch_kev_catalog
from app.services.risk import compute_risk_score

logger = logging.getLogger(__name__)


async def ingest_kev_catalog(db: Session) -> int:
    entries = await fetch_kev_catalog()
    ids = [entry["cveID"] for entry in entries if entry.get("cveID")]
    existing = {cve.id: cve for cve in db.query(CVE).filter(CVE.id.in_(ids)).all()} if ids else {}

    count = 0
    for entry in entries:
        cve_id = entry.get("cveID")
        if not cve_id:
            continue

        cve = existing.get(cve_id)
        if cve is None:
            cve = CVE(
                id=cve_id,
                description=entry.get("shortDescription", ""),
                vendor=entry.get("vendorProject"),
                product=entry.get("product"),
            )
            db.add(cve)
            existing[cve_id] = cve

        cve.known_exploited = True
        cve.risk_score = compute_risk_score(cve.cvss_score, cve.epss_score, True)
        count += 1

    db.commit()
    logger.info("KEV ingestion: marked %d CVEs as known exploited", count)
    return count
