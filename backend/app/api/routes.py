"""API routes for v1."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.api.schemas import CVEListResponse, CVEOut
from app.database.session import get_db
from app.models.cve import CVE
from app.scheduler.epss_ingest import ingest_epss_scores
from app.scheduler.kev_ingest import ingest_kev_catalog
from app.scheduler.nvd_ingest import ingest_recent_cves
from app.scheduler.pipeline import run_full_ingest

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
        query = query.filter(CVE.vendor.ilike(vendor))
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
