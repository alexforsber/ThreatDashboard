"""CVE model — the core table the dashboard is built around.

Fields mirror what NIST NVD and CISA KEV provide, plus room for the
custom risk score computed in Phase 6.
"""

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.session import Base


class CVE(Base):
    __tablename__ = "cves"

    id: Mapped[str] = mapped_column(String(20), primary_key=True)  # e.g. CVE-2026-12345
    description: Mapped[str] = mapped_column(Text, default="")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    known_exploited: Mapped[bool] = mapped_column(Boolean, default=False)  # CISA KEV
    vendor: Mapped[str | None] = mapped_column(String(120), nullable=True)
    product: Mapped[str | None] = mapped_column(String(200), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_modified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    # Custom composite risk score (Phase 6). Nullable until computed.
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)

    def __repr__(self) -> str:  # pragma: no cover
        return f"<CVE {self.id} cvss={self.cvss_score} kev={self.known_exploited}>"
