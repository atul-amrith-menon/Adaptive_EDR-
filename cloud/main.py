"""
cloud/main.py
-------------
FastAPI application entrypoint for the EDR Cloud Brain.

Start-up sequence
-----------------
1. Load settings from .env
2. Configure structured JSON logging (structlog)
3. Initialise database (create tables)
4. Mount the API router
5. Configure rate limiting, CORS, and exception handlers
6. Run with Uvicorn (TLS or plain depending on environment)

Run (development, plain HTTP)
-----------------------------
    uvicorn main:app --host 0.0.0.0 --port 8443 --reload

Run (production, mTLS)
----------------------
    uvicorn main:app \
        --host 0.0.0.0 \
        --port 8443 \
        --ssl-certfile ../certs/server.crt \
        --ssl-keyfile  ../certs/server.key
"""

from __future__ import annotations

import datetime
import logging
import sys
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import structlog
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from api import router
from config import get_settings
from database import health_check, init_db
from decision_engine import get_decision_engine

# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

settings = get_settings()


# ---------------------------------------------------------------------------
# Structured logging (structlog)
# ---------------------------------------------------------------------------

def _configure_logging() -> None:
    log_level = getattr(logging, settings.log_level.upper(), logging.INFO)

    structlog.configure(
        wrapper_class=structlog.make_filtering_bound_logger(log_level),
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.JSONRenderer(),
        ],
        logger_factory=structlog.PrintLoggerFactory(sys.stdout),
    )
    # Also configure stdlib logging so SQLAlchemy / Uvicorn logs are captured
    logging.basicConfig(
        level=log_level,
        format="%(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )


_configure_logging()
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Rate limiter
# ---------------------------------------------------------------------------

limiter = Limiter(key_func=get_remote_address, default_limits=[settings.rate_limit_ingest])


# ---------------------------------------------------------------------------
# Application lifespan
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Startup and shutdown logic."""
    logger.info("EDR Cloud Brain starting up…")
    init_db()
    logger.info("Database initialised.")
    yield
    # Cleanup
    engine = get_decision_engine()
    await engine.close()
    logger.info("EDR Cloud Brain shut down cleanly.")


# ---------------------------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Adaptive EDR — Cloud Brain",
    description=(
        "Receives telemetry from EDR agents, runs AI-powered threat analysis, "
        "and pushes real-time containment commands via SSE."
    ),
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.debug else None,
    redoc_url="/redoc" if settings.debug else None,
)

# ── Rate limiting ─────────────────────────────────────────────────────────
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]
app.add_middleware(SlowAPIMiddleware)

# ── CORS ─────────────────────────────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if settings.debug else [],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# ── Router ────────────────────────────────────────────────────────────────
app.include_router(router, prefix="/api/v1")


# ---------------------------------------------------------------------------
# Global exception handlers
# ---------------------------------------------------------------------------

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.error("Unhandled exception on %s %s: %s", request.method, request.url, exc)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "internal_server_error",
            "message": "An unexpected error occurred. Please try again later.",
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        },
    )


# ---------------------------------------------------------------------------
# Request logging middleware
# ---------------------------------------------------------------------------

@app.middleware("http")
async def log_requests(request: Request, call_next: Any) -> Any:
    start = datetime.datetime.utcnow()
    response = await call_next(request)
    duration_ms = (datetime.datetime.utcnow() - start).total_seconds() * 1000
    logger.info(
        "%s %s → %d (%.1f ms)",
        request.method,
        request.url.path,
        response.status_code,
        duration_ms,
    )
    return response


# ---------------------------------------------------------------------------
# Root
# ---------------------------------------------------------------------------

@app.get("/", include_in_schema=False)
async def root() -> dict[str, Any]:
    return {
        "service": "Adaptive EDR Cloud Brain",
        "version": "1.0.0",
        "status": "running",
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "database": health_check(),
    }
