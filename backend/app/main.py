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
from app.scheduler.nvd_ingest import ingest_recent_cves

logger = logging.getLogger(__name__)

scheduler = AsyncIOScheduler()


async def _run_scheduled_ingest() -> None:
    db = SessionLocal()
    try:
        await ingest_recent_cves(db)
    except Exception:
        logger.exception("Scheduled NVD ingestion failed")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    scheduler.add_job(_run_scheduled_ingest, "interval", hours=6, id="nvd_ingest")
    scheduler.start()
    asyncio.create_task(_run_scheduled_ingest())  # initial fill so the demo isn't empty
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
