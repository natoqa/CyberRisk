import logging
import time
from threading import Lock
from uuid import uuid4

from fastapi import APIRouter, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException

from cyberrisk_engine import __version__ as engine_version

from .api import assistant, auth, datasets, inventory, operations, policies, public_lab, research, sources
from .core.config import settings
from .models.identity import Role
from .security.auth import DB

log = logging.getLogger("cyberrisk")
app = FastAPI(title="CyberRisk Intelligence", version="0.1.0",
              description="Defensive vulnerability operations and exact ordinal-policy verification.")
if settings.cors_origins:
    app.add_middleware(CORSMiddleware, allow_origins=list(settings.cors_origins),
                       allow_credentials=True, allow_methods=["GET", "POST", "PATCH", "DELETE"],
                       allow_headers=["Authorization", "Content-Type", "X-CyberRisk-Client"])

RATE_WINDOWS = {}
RATE_LOCK = Lock()


def response(request, status, code, info=None):
    value = {"error": code, "correlation_id": str(request.state.correlation)}
    if info is not None:
        value["details"] = info
    return JSONResponse(value, status_code=status)


@app.middleware("http")
async def request_context(request: Request, call_next):
    request.state.correlation = uuid4()
    length = request.headers.get("content-length", "")
    if length and (not length.isdecimal() or int(length) > 1024 * 1024):
        return response(request, 413, "REQUEST_TOO_LARGE")
    if request.url.path.startswith("/api/v1/public/"):
        remote = request.client.host if request.client else "unknown"
        window = int(time.monotonic() // 60)
        with RATE_LOCK:
            if len(RATE_WINDOWS) > 4096:
                for key in list(RATE_WINDOWS):
                    if key[1] < window:
                        del RATE_WINDOWS[key]
            key = (remote, window)
            if RATE_WINDOWS.get(key, 0) >= 90 or (len(RATE_WINDOWS) >= 8192 and key not in RATE_WINDOWS):
                return response(request, 429, "PUBLIC_RATE_LIMITED")
            RATE_WINDOWS[key] = RATE_WINDOWS.get(key, 0) + 1
    result = await call_next(request)
    result.headers["X-Correlation-ID"] = str(request.state.correlation)
    result.headers["X-Content-Type-Options"] = "nosniff"
    result.headers["X-Frame-Options"] = "DENY"
    result.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/"):
        result.headers["Cache-Control"] = "no-store"
    return result


@app.exception_handler(StarletteHTTPException)
async def http_error(request, error):
    if isinstance(error.detail, dict):
        return response(request, error.status_code, error.detail.get("code", "HTTP_ERROR"), error.detail)
    return response(request, error.status_code, error.detail)


@app.exception_handler(RequestValidationError)
async def invalid_input(request, error):
    details = [{"field": list(item["loc"]), "type": item["type"]} for item in error.errors()]
    return response(request, 422, "VALIDATION_FAILED", details)


@app.exception_handler(ValueError)
async def invalid_contract(request, error):
    return response(request, 422, "INVALID_CONTRACT", str(error))


@app.exception_handler(IntegrityError)
async def data_conflict(request, error):
    return response(request, 409, "DATA_CONFLICT")


@app.exception_handler(SQLAlchemyError)
async def database_failure(request, error):
    log.error("database error %s %s", type(error).__name__, request.state.correlation)
    return response(request, 503, "DATABASE_UNAVAILABLE")


@app.exception_handler(Exception)
async def server_error(request, error):
    log.error("unexpected error %s %s", type(error).__name__, request.state.correlation)
    return response(request, 500, "INTERNAL_ERROR")


status = APIRouter(tags=["status"])


@status.get("/health")
def health():
    return {"status": "ok"}


@status.get("/ready")
def ready(db: DB):
    db.execute(text("SELECT 1"))
    db.scalar(select(Role.name).limit(1))
    return {"status": "ready"}


@status.get("/version")
def version():
    return {"application": app.version, "engine": engine_version}


api = APIRouter(prefix="/api/v1")
for routes in (status, assistant.router, auth.router, datasets.router, inventory.router, policies.router, operations.router, public_lab.router, research.router, sources.router):
    api.include_router(routes)
app.include_router(status)
app.include_router(api)
