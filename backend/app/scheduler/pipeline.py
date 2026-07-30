"""Runs the full ingestion pipeline in dependency order: NVD -> KEV -> EPSS.

KEV runs after NVD so it can enrich CVEs NVD already pulled in (and
backfill any KEV-listed CVE that NVD's recency window missed). EPSS runs
last so the risk score it feeds into reflects the freshest CVSS and KEV
data from the same run.
"""

import logging

from sqlalchemy.orm import Session

from app.scheduler.epss_ingest import ingest_epss_scores
from app.scheduler.kev_ingest import ingest_kev_catalog
from app.scheduler.nvd_ingest import ingest_recent_cves

logger = logging.getLogger(__name__)


async def run_full_ingest(db: Session, days_back: int = 7) -> dict[str, int]:
    nvd_count = await ingest_recent_cves(db, days_back=days_back)
    kev_count = await ingest_kev_catalog(db)
    epss_count = await ingest_epss_scores(db)
    logger.info("Full ingest pipeline: nvd=%d kev=%d epss=%d", nvd_count, kev_count, epss_count)
    return {"nvd": nvd_count, "kev": kev_count, "epss": epss_count}
