"""Periodic job: pull recently modified CVEs from NVD and upsert into the DB."""

import logging

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.cve import CVE
from app.services.nvd import NVDClient, parse_cve

logger = logging.getLogger(__name__)


async def ingest_recent_cves(db: Session, days_back: int = 7) -> int:
    settings = get_settings()
    client = NVDClient(api_key=settings.nvd_api_key)
    raw_records = await client.fetch_recent(days_back=days_back)

    count = 0
    for raw in raw_records:
        fields = parse_cve(raw)
        existing = db.get(CVE, fields["id"])
        if existing:
            for key, value in fields.items():
                setattr(existing, key, value)
        else:
            db.add(CVE(**fields))
        count += 1

    db.commit()
    logger.info("NVD ingestion: upserted %d CVEs", count)
    return count
