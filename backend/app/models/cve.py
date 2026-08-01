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
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)
    cvss_severity: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)
    known_exploited: Mapped[bool] = mapped_column(Boolean, default=False, index=True)  # CISA KEV
    vendor: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    product: Mapped[str | None] = mapped_column(String(200), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    last_modified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)

    # Custom composite risk score (Phase 6). Nullable until computed.
    # Indexed — it's the default sort column on the main CVE list endpoint.
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)

    def __repr__(self) -> str:  # pragma: no cover
        return f"<CVE {self.id} cvss={self.cvss_score} kev={self.known_exploited}>"
