"""Builds (or refreshes) today's daily threat briefing.

Runs at the end of the ingestion pipeline so the report reflects the
freshest data from that run. Idempotent per calendar day — re-running on
the same UTC date updates the existing row instead of creating a
duplicate, which is what happens naturally since ingestion (and this
job with it) runs every 6 hours.
"""

import asyncio
import logging
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app.models.cve import CVE
from app.models.daily_report import DailyReport
from app.services.summary import generate_summary

logger = logging.getLogger(__name__)

TOP_THREATS_COUNT = 5


async def generate_daily_report(db: Session) -> DailyReport:
    total_cves = db.query(CVE).count()
    critical_count = db.query(CVE).filter(CVE.cvss_severity == "CRITICAL").count()
    known_exploited_count = db.query(CVE).filter(CVE.known_exploited.is_(True)).count()

    top_threats = (
        db.query(CVE)
        .filter(CVE.risk_score.isnot(None))
        .order_by(CVE.risk_score.desc())
        .limit(TOP_THREATS_COUNT)
        .all()
    )

    # generate_summary() is synchronous and, once an Anthropic API key is
    # configured, makes a blocking network call — running it inline here
    # would stall the whole asyncio event loop (and every other in-flight
    # request) for the duration of that call. Push it to a worker thread.
    summary_text, is_ai_generated = await asyncio.to_thread(
        generate_summary, total_cves, critical_count, known_exploited_count, top_threats
    )

    today = datetime.now(UTC).date()
    report = db.query(DailyReport).filter(DailyReport.report_date == today).one_or_none()
    if report is None:
        report = DailyReport(report_date=today)
        db.add(report)

    report.summary = summary_text
    report.is_ai_generated = is_ai_generated
    report.generated_at = datetime.now(UTC)
    report.total_cves = total_cves
    report.critical_count = critical_count
    report.known_exploited_count = known_exploited_count
    report.top_threat_ids = ",".join(c.id for c in top_threats)

    db.commit()
    logger.info(
        "Daily report generated for %s (ai=%s, total=%d, critical=%d, kev=%d)",
        today,
        is_ai_generated,
        total_cves,
        critical_count,
        known_exploited_count,
    )
    return report
