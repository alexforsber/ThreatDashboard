"""FastAPI application factory and entrypoint."""

import asyncio
import logging
from contextlib import asynccontextmanager

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router as api_router
from app.core.config import get_settings
from app.database.session import Base, SessionLocal, engine
from app.scheduler.pipeline import run_full_ingest
from app.scheduler.report_generator import generate_daily_report

logger = logging.getLogger(__name__)

scheduler = AsyncIOScheduler()
_startup_ingest_task: asyncio.Task | None = None


async def _run_scheduled_ingest() -> None:
    db = SessionLocal()
    try:
        await run_full_ingest(db)
        # Regenerate today's briefing with the data this run just refreshed.
        await generate_daily_report(db)
    except Exception:
        logger.exception("Scheduled ingestion pipeline failed")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _startup_ingest_task
    Base.metadata.create_all(bind=engine)
    scheduler.add_job(_run_scheduled_ingest, "interval", hours=6, id="full_ingest")
    scheduler.start()
    # Keep a reference — an unreferenced asyncio.Task can be garbage
    # collected mid-run, silently killing the startup fill.
    _startup_ingest_task = asyncio.create_task(_run_scheduled_ingest())
    yield
    scheduler.shutdown()


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description=(
            "Cyber threat intelligence dashboard API. "
            "Aggregates public data from NIST NVD, CISA KEV, MITRE ATT&CK, "
            "and FIRST EPSS."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(api_router, prefix=settings.api_v1_prefix)
    return app


app = create_app()
