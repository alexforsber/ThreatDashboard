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


class StatsSummary(BaseModel):
    total_cves: int
    known_exploited_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    avg_risk_score: float
    added_last_7_days: int


class TimelinePoint(BaseModel):
    date: str
    count: int


class TimelineResponse(BaseModel):
    items: list[TimelinePoint]


class VendorCount(BaseModel):
    vendor: str
    count: int
    avg_risk_score: float


class TopVendorsResponse(BaseModel):
    items: list[VendorCount]


class VendorGeoPoint(BaseModel):
    country: str
    lat: float
    lon: float
    cve_count: int
    avg_risk_score: float


class VendorGeoResponse(BaseModel):
    items: list[VendorGeoPoint]


class TopThreatRef(BaseModel):
    id: str
    vendor: str | None
    product: str | None
    risk_score: float | None
    cvss_severity: str | None


class DailyReportOut(BaseModel):
    report_date: str  # YYYY-MM-DD
    summary: str
    generated_at: datetime
    is_ai_generated: bool
    total_cves: int
    critical_count: int
    known_exploited_count: int
    top_threats: list[TopThreatRef]
