"""DailyReport model — one row per calendar day summarizing the current
threat landscape, regenerated each ingestion run.

`top_threat_ids` stores a comma-separated snapshot of CVE IDs at
generation time (not a JSON column, to stay portable between SQLite in
tests and Postgres in production) so a historical report's referenced
CVEs stay fixed even as later ingestion runs update those rows.
"""

from datetime import date, datetime

from sqlalchemy import Date, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.session import Base


class DailyReport(Base):
    __tablename__ = "daily_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_date: Mapped[date] = mapped_column(Date, unique=True, index=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    generated_at: Mapped[datetime] = mapped_column(DateTime)
    is_ai_generated: Mapped[bool] = mapped_column(default=False)

    total_cves: Mapped[int] = mapped_column(Integer, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, default=0)
    known_exploited_count: Mapped[int] = mapped_column(Integer, default=0)

    # Comma-separated CVE ids, ordered by risk_score desc at generation time.
    top_threat_ids: Mapped[str] = mapped_column(String(500), default="")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<DailyReport {self.report_date} ai={self.is_ai_generated}>"
