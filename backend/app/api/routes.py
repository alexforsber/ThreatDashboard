"""API routes for v1."""

import csv
import io
from datetime import UTC, date, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.schemas import (
    CVEListResponse,
    CVEOut,
    DailyReportOut,
    StatsSummary,
    TimelineResponse,
    TopThreatRef,
    TopVendorsResponse,
    VendorCount,
    VendorGeoPoint,
    VendorGeoResponse,
)
from app.core.security import require_admin
from app.database.session import get_db
from app.models.cve import CVE
from app.models.daily_report import DailyReport
from app.scheduler.epss_ingest import ingest_epss_scores
from app.scheduler.kev_ingest import ingest_kev_catalog
from app.scheduler.nvd_ingest import ingest_recent_cves
from app.scheduler.pipeline import run_full_ingest
from app.scheduler.report_generator import generate_daily_report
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
    last_ingested_at: datetime | None = None


@router.get("/health", response_model=HealthResponse, tags=["system"])
def health(db: Session = Depends(get_db)) -> HealthResponse:
    """Liveness check used by the frontend, Docker, and CI.

    `last_ingested_at` doubles as a data-freshness signal: it's the most
    recent DailyReport.generated_at, which only advances when a full
    ingestion run *and* report regeneration both succeed — so a stuck or
    failing ingestion pipeline shows up here even though the API itself
    is still responding normally.
    """
    latest_report = db.query(DailyReport).order_by(DailyReport.generated_at.desc()).first()
    return HealthResponse(
        status="ok",
        service="threat-dashboard-api",
        time=datetime.now(UTC),
        last_ingested_at=latest_report.generated_at if latest_report else None,
    )


def _apply_cve_filters(
    query,
    search: str | None,
    vendor: str | None,
    severity: str | None,
    known_exploited: bool | None,
):
    if search:
        like = f"%{search}%"
        query = query.filter(or_(CVE.id.ilike(like), CVE.description.ilike(like)))
    if vendor:
        query = query.filter(CVE.vendor.ilike(f"%{vendor}%"))
    if severity:
        query = query.filter(CVE.cvss_severity == severity.upper())
    if known_exploited is not None:
        query = query.filter(CVE.known_exploited == known_exploited)
    return query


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
    query = _apply_cve_filters(db.query(CVE), search, vendor, severity, known_exploited)

    total = query.count()
    sort_column = _SORT_FIELDS.get(sort_by, CVE.risk_score)
    items = (
        query.order_by(sort_column.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return CVEListResponse(items=items, total=total, page=page, page_size=page_size)


CVE_EXPORT_MAX_ROWS = 5000
_CVE_EXPORT_HEADER = [
    "CVE ID",
    "Severity",
    "CVSS Score",
    "EPSS Score",
    "KEV",
    "Vendor",
    "Product",
    "Risk Score",
    "Published",
    "Last Modified",
    "Description",
]


def _cve_export_row(cve: CVE) -> list[str]:
    return [
        cve.id,
        cve.cvss_severity or "",
        cve.cvss_score if cve.cvss_score is not None else "",
        cve.epss_score if cve.epss_score is not None else "",
        "Yes" if cve.known_exploited else "No",
        cve.vendor or "",
        cve.product or "",
        cve.risk_score if cve.risk_score is not None else "",
        cve.published_at.isoformat() if cve.published_at else "",
        cve.last_modified_at.isoformat() if cve.last_modified_at else "",
        cve.description,
    ]


@router.get("/cves/export", tags=["cves"])
def export_cves(
    db: Session = Depends(get_db),
    search: str | None = Query(None),
    vendor: str | None = Query(None),
    severity: str | None = Query(None),
    known_exploited: bool | None = Query(None),
    sort_by: str = Query("risk_score"),
) -> Response:
    """CSV export of the current filter — same filters as `/cves`, but
    unpaginated (capped at CVE_EXPORT_MAX_ROWS; narrow the filter for more).
    """
    query = _apply_cve_filters(db.query(CVE), search, vendor, severity, known_exploited)
    sort_column = _SORT_FIELDS.get(sort_by, CVE.risk_score)
    rows = query.order_by(sort_column.desc()).limit(CVE_EXPORT_MAX_ROWS).all()

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(_CVE_EXPORT_HEADER)
    for cve in rows:
        writer.writerow(_cve_export_row(cve))

    filename = f"cve-export-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}.csv"
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/cves/{cve_id}", response_model=CVEOut, tags=["cves"])
def get_cve(cve_id: str, db: Session = Depends(get_db)) -> CVE:
    cve = db.get(CVE, cve_id.upper())
    if not cve:
        raise HTTPException(status_code=404, detail="CVE not found")
    return cve


@router.post("/admin/ingest/nvd", tags=["admin"], dependencies=[Depends(require_admin)])
async def trigger_nvd_ingest(
    days_back: int = Query(7, ge=1, le=120),
    db: Session = Depends(get_db),
) -> dict:
    count = await ingest_recent_cves(db, days_back=days_back)
    return {"ingested": count}


@router.post("/admin/ingest/kev", tags=["admin"], dependencies=[Depends(require_admin)])
async def trigger_kev_ingest(db: Session = Depends(get_db)) -> dict:
    count = await ingest_kev_catalog(db)
    return {"updated": count}


@router.post("/admin/ingest/epss", tags=["admin"], dependencies=[Depends(require_admin)])
async def trigger_epss_ingest(db: Session = Depends(get_db)) -> dict:
    count = await ingest_epss_scores(db)
    return {"updated": count}


@router.post("/admin/ingest/all", tags=["admin"], dependencies=[Depends(require_admin)])
async def trigger_full_ingest(
    days_back: int = Query(7, ge=1, le=120),
    db: Session = Depends(get_db),
) -> dict:
    """Run NVD, then KEV, then EPSS ingestion in order (also runs on a schedule)."""
    result = await run_full_ingest(db, days_back=days_back)
    # Keep the daily briefing in sync with a manual trigger, same as the
    # scheduled job — otherwise the briefing looks stale until the next
    # 6-hour cycle even though the underlying data just changed.
    await generate_daily_report(db)
    return result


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


def _resolve_top_threats(db: Session, top_threat_ids: str) -> list[TopThreatRef]:
    """Re-resolves the CVE ids snapshotted on a report against current CVE data."""
    ids = [i for i in top_threat_ids.split(",") if i]
    if not ids:
        return []
    cves = {cve.id: cve for cve in db.query(CVE).filter(CVE.id.in_(ids)).all()}
    refs = []
    for cve_id in ids:
        cve = cves.get(cve_id)
        if cve is None:
            continue  # removed/renamed since the report was generated
        refs.append(
            TopThreatRef(
                id=cve.id,
                vendor=cve.vendor,
                product=cve.product,
                risk_score=cve.risk_score,
                cvss_severity=cve.cvss_severity,
            )
        )
    return refs


def _to_report_out(db: Session, report: DailyReport) -> DailyReportOut:
    return DailyReportOut(
        report_date=report.report_date.isoformat(),
        summary=report.summary,
        generated_at=report.generated_at,
        is_ai_generated=report.is_ai_generated,
        total_cves=report.total_cves,
        critical_count=report.critical_count,
        known_exploited_count=report.known_exploited_count,
        top_threats=_resolve_top_threats(db, report.top_threat_ids),
    )


def _get_report_or_404(db: Session, report_date: str) -> DailyReport:
    if report_date == "latest":
        report = db.query(DailyReport).order_by(DailyReport.report_date.desc()).first()
    else:
        try:
            parsed_date = date.fromisoformat(report_date)
        except ValueError:
            raise HTTPException(
                status_code=400, detail="report_date must be 'latest' or YYYY-MM-DD"
            ) from None
        report = db.query(DailyReport).filter(DailyReport.report_date == parsed_date).one_or_none()

    if report is None:
        raise HTTPException(status_code=404, detail="No daily report found for that date")
    return report


def _render_report_markdown(report: DailyReportOut) -> str:
    lines = [
        f"# Threat Dashboard — Daily Briefing — {report.report_date}",
        "",
        report.summary,
        "",
        "## Key stats",
        "",
        f"- Total tracked CVEs: {report.total_cves}",
        f"- Critical severity: {report.critical_count}",
        f"- Confirmed actively exploited (CISA KEV): {report.known_exploited_count}",
        "",
    ]
    if report.top_threats:
        lines.append("## Top threats")
        lines.append("")
        for threat in report.top_threats:
            vendor_product = (
                " ".join(filter(None, [threat.vendor, threat.product])) or "Unknown vendor/product"
            )
            score = f"{threat.risk_score:.0f}/100" if threat.risk_score is not None else "unscored"
            lines.append(f"- **{threat.id}** — {vendor_product} — risk {score}")
        lines.append("")
    lines.append(
        f"_Generated {report.generated_at.isoformat()} "
        f"({'AI-generated' if report.is_ai_generated else 'auto-generated'})._"
    )
    return "\n".join(lines)


@router.get("/reports/latest", response_model=DailyReportOut, tags=["reports"])
def get_latest_report(db: Session = Depends(get_db)) -> DailyReportOut:
    report = _get_report_or_404(db, "latest")
    return _to_report_out(db, report)


@router.get("/reports/{report_date}", response_model=DailyReportOut, tags=["reports"])
def get_report_by_date(report_date: str, db: Session = Depends(get_db)) -> DailyReportOut:
    report = _get_report_or_404(db, report_date)
    return _to_report_out(db, report)


@router.get("/reports/{report_date}/markdown", tags=["reports"])
def get_report_markdown(report_date: str, db: Session = Depends(get_db)) -> Response:
    report = _get_report_or_404(db, report_date)
    markdown = _render_report_markdown(_to_report_out(db, report))
    filename = f"threat-report-{report.report_date.isoformat()}.md"
    return Response(
        content=markdown,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post(
    "/admin/reports/generate",
    response_model=DailyReportOut,
    tags=["admin"],
    dependencies=[Depends(require_admin)],
)
async def trigger_report_generation(db: Session = Depends(get_db)) -> DailyReportOut:
    report = await generate_daily_report(db)
    return _to_report_out(db, report)
