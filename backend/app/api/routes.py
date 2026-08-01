"""API routes for v1."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.schemas import (
    CVEListResponse,
    CVEOut,
    StatsSummary,
    TimelineResponse,
    TopVendorsResponse,
    VendorCount,
    VendorGeoPoint,
    VendorGeoResponse,
)
from app.database.session import get_db
from app.models.cve import CVE
from app.scheduler.epss_ingest import ingest_epss_scores
from app.scheduler.kev_ingest import ingest_kev_catalog
from app.scheduler.nvd_ingest import ingest_recent_cves
from app.scheduler.pipeline import run_full_ingest
from app.services.vendor_geo import COUNTRY_COORDS, lookup_country

router = APIRouter()

_SORT_FIELDS = {
    "risk_score": CVE.risk_score,
    "cvss_score": CVE.cvss_score,
    "epss_score": CVE.epss_score,
    "last_modified_at": CVE.last_modified_at,
}


class HealthResponse(BaseModel):
    status: str
    service: str
    time: datetime


@router.get("/health", response_model=HealthResponse, tags=["system"])
def health() -> HealthResponse:
    """Liveness check used by the frontend, Docker, and CI."""
    return HealthResponse(
        status="ok",
        service="threat-dashboard-api",
        time=datetime.now(UTC),
    )


@router.get("/cves", response_model=CVEListResponse, tags=["cves"])
def list_cves(
    db: Session = Depends(get_db),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: str | None = Query(None, description="Match against CVE ID or description"),
    vendor: str | None = Query(None),
    severity: str | None = Query(None, description="LOW | MEDIUM | HIGH | CRITICAL"),
    known_exploited: bool | None = Query(None),
    sort_by: str = Query(
        "risk_score", description="risk_score | cvss_score | epss_score | last_modified_at"
    ),
) -> CVEListResponse:
    query = db.query(CVE)

    if search:
        like = f"%{search}%"
        query = query.filter(or_(CVE.id.ilike(like), CVE.description.ilike(like)))
    if vendor:
        query = query.filter(CVE.vendor.ilike(f"%{vendor}%"))
    if severity:
        query = query.filter(CVE.cvss_severity == severity.upper())
    if known_exploited is not None:
        query = query.filter(CVE.known_exploited == known_exploited)

    total = query.count()
    sort_column = _SORT_FIELDS.get(sort_by, CVE.risk_score)
    items = (
        query.order_by(sort_column.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return CVEListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/cves/{cve_id}", response_model=CVEOut, tags=["cves"])
def get_cve(cve_id: str, db: Session = Depends(get_db)) -> CVE:
    cve = db.get(CVE, cve_id.upper())
    if not cve:
        raise HTTPException(status_code=404, detail="CVE not found")
    return cve


@router.post("/admin/ingest/nvd", tags=["admin"])
async def trigger_nvd_ingest(
    days_back: int = Query(7, ge=1, le=120),
    db: Session = Depends(get_db),
) -> dict:
    count = await ingest_recent_cves(db, days_back=days_back)
    return {"ingested": count}


@router.post("/admin/ingest/kev", tags=["admin"])
async def trigger_kev_ingest(db: Session = Depends(get_db)) -> dict:
    count = await ingest_kev_catalog(db)
    return {"updated": count}


@router.post("/admin/ingest/epss", tags=["admin"])
async def trigger_epss_ingest(db: Session = Depends(get_db)) -> dict:
    count = await ingest_epss_scores(db)
    return {"updated": count}


@router.post("/admin/ingest/all", tags=["admin"])
async def trigger_full_ingest(
    days_back: int = Query(7, ge=1, le=120),
    db: Session = Depends(get_db),
) -> dict:
    """Run NVD, then KEV, then EPSS ingestion in order (also runs on a schedule)."""
    return await run_full_ingest(db, days_back=days_back)


@router.get("/stats/summary", response_model=StatsSummary, tags=["stats"])
def stats_summary(db: Session = Depends(get_db)) -> StatsSummary:
    total = db.query(CVE).count()
    known_exploited = db.query(CVE).filter(CVE.known_exploited.is_(True)).count()

    severity_counts = dict(
        db.query(CVE.cvss_severity, func.count(CVE.id))
        .filter(CVE.cvss_severity.isnot(None))
        .group_by(CVE.cvss_severity)
        .all()
    )

    avg_risk = db.query(func.avg(CVE.risk_score)).scalar()
    week_ago = datetime.now(UTC) - timedelta(days=7)
    added_last_7_days = db.query(CVE).filter(CVE.published_at >= week_ago).count()

    return StatsSummary(
        total_cves=total,
        known_exploited_count=known_exploited,
        critical_count=severity_counts.get("CRITICAL", 0),
        high_count=severity_counts.get("HIGH", 0),
        medium_count=severity_counts.get("MEDIUM", 0),
        low_count=severity_counts.get("LOW", 0),
        avg_risk_score=round(avg_risk, 2) if avg_risk is not None else 0.0,
        added_last_7_days=added_last_7_days,
    )


@router.get("/stats/timeline", response_model=TimelineResponse, tags=["stats"])
def stats_timeline(
    db: Session = Depends(get_db),
    days: int = Query(90, ge=7, le=365),
) -> TimelineResponse:
    """Daily count of CVEs published in the last `days` days."""
    since = datetime.now(UTC) - timedelta(days=days)
    day_expr = func.date(CVE.published_at)
    rows = (
        db.query(day_expr.label("day"), func.count(CVE.id))
        .filter(CVE.published_at >= since)
        .group_by(day_expr)
        .order_by(day_expr)
        .all()
    )
    return TimelineResponse(
        items=[{"date": str(day), "count": count} for day, count in rows if day is not None]
    )


@router.get("/stats/top-vendors", response_model=TopVendorsResponse, tags=["stats"])
def stats_top_vendors(
    db: Session = Depends(get_db),
    limit: int = Query(10, ge=1, le=50),
) -> TopVendorsResponse:
    rows = (
        db.query(CVE.vendor, func.count(CVE.id), func.avg(CVE.risk_score))
        .filter(CVE.vendor.isnot(None))
        .group_by(CVE.vendor)
        .order_by(func.count(CVE.id).desc())
        .limit(limit)
        .all()
    )
    return TopVendorsResponse(
        items=[
            VendorCount(vendor=vendor, count=count, avg_risk_score=round(avg_risk or 0, 2))
            for vendor, count, avg_risk in rows
        ]
    )


@router.get("/stats/vendor-geo", response_model=VendorGeoResponse, tags=["stats"])
def stats_vendor_geo(db: Session = Depends(get_db)) -> VendorGeoResponse:
    """CVE counts and average risk grouped by vendor HQ country.

    This is vendor origin, not attack origin — NVD/KEV/EPSS carry no
    geographic attack data. Vendors we don't recognize are excluded.
    """
    rows = (
        db.query(CVE.vendor, func.count(CVE.id), func.avg(CVE.risk_score))
        .filter(CVE.vendor.isnot(None))
        .group_by(CVE.vendor)
        .all()
    )

    by_country: dict[str, dict] = {}
    for vendor, count, avg_risk in rows:
        country = lookup_country(vendor)
        if not country or country not in COUNTRY_COORDS:
            continue
        bucket = by_country.setdefault(country, {"count": 0, "risk_sum": 0.0, "risk_n": 0})
        bucket["count"] += count
        if avg_risk is not None:
            bucket["risk_sum"] += avg_risk * count
            bucket["risk_n"] += count

    items = []
    for country, data in by_country.items():
        lat, lon = COUNTRY_COORDS[country]
        avg_risk = data["risk_sum"] / data["risk_n"] if data["risk_n"] else 0.0
        items.append(
            VendorGeoPoint(
                country=country,
                lat=lat,
                lon=lon,
                cve_count=data["count"],
                avg_risk_score=round(avg_risk, 2),
            )
        )
    items.sort(key=lambda p: -p.cve_count)

    return VendorGeoResponse(items=items)
