"""Pydantic response models for the API."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class CVEOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    description: str
    cvss_score: float | None
    cvss_severity: str | None
    epss_score: float | None
    known_exploited: bool
    vendor: str | None
    product: str | None
    published_at: datetime | None
    last_modified_at: datetime | None
    risk_score: float | None


class CVEListResponse(BaseModel):
    items: list[CVEOut]
    total: int
    page: int
    page_size: int
