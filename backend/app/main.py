from contextlib import asynccontextmanager

import jwt
from fastapi import FastAPI, Query, Request, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from sqlalchemy import inspect, text

from app.api.v1 import agents, analytics, auth, evaluation, firewall, hf_benchmark, integrations, investigation, organizations, projects, security
from app.core.config import get_settings
from app.core.logging import setup_logging
from app.core.rate_limit import cache_client
from app.core.security import decode_token
from app.database.session import Base, SessionLocal, engine
from app.evaluation.runner import seed_default_scenarios
from app.models.entities import OrganizationMember
from app.websocket.manager import ws_manager

settings = get_settings()
setup_logging(settings.DEBUG)


def _ensure_runtime_columns() -> None:
    """Safely adds newly introduced columns on existing dev SQLite/Postgres tables if missing."""
    inspector = inspect(engine)
    additions = {
        "firewall_decisions": [
            ("dlp_details", "JSON DEFAULT '{}'"),
            ("authorization_details", "JSON DEFAULT '{}'"),
            ("taint_details", "JSON DEFAULT '{}'"),
            ("sequence_details", "JSON DEFAULT '{}'"),
            ("explanation_json", "JSON DEFAULT '{}'"),
            ("risk_score", "FLOAT DEFAULT 0.0"),
        ],
        "approval_requests": [
            ("action_hash", "VARCHAR(128) DEFAULT ''"),
            ("session_id", "VARCHAR(100) DEFAULT ''"),
            ("risk_level", "VARCHAR(30) DEFAULT 'HIGH'"),
            ("approved_params_snapshot", "JSON DEFAULT '{}'"),
        ],
        "security_policies": [
            ("critical_risk_tools", "JSON DEFAULT '[\"delete_data\",\"delete_database\"]'"),
            ("allowed_tools", "JSON DEFAULT '[]'"),
            ("restricted_tools", "JSON DEFAULT '[\"send_email\",\"make_purchase\",\"call_external_api\"]'"),
            ("blocked_actions", "JSON DEFAULT '[]'"),
            ("destination_allowlist", "JSON DEFAULT '[]'"),
            ("destination_denylist", "JSON DEFAULT '[\"evil.com\",\"attacker@evil.com\",\"maildrop.cc\",\"darknet-hub.net\"]'"),
            ("dlp_rules_config", "JSON DEFAULT '{\"block_on_secret\":true,\"flag_on_pii\":true,\"block_untrusted_outbound_dlp\":true}'"),
            ("max_tool_calls_per_session", "INTEGER DEFAULT 20"),
        ],
    }
    with engine.begin() as conn:
        for table, cols in additions.items():
            if not inspector.has_table(table):
                continue
            existing = {c["name"] for c in inspector.get_columns(table)}
            for col_name, col_def in cols:
                if col_name not in existing:
                    conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    _ensure_runtime_columns()
    db = SessionLocal()
    try:
        seed_default_scenarios(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="Agent Firewall API",
    description="Enterprise-Grade, Action-Aware Multi-Tenant Security Firewall for AI Agents",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_origin_regex=r"https://.*\.vercel\.app",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    # Request size limit check
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > settings.MAX_REQUEST_SIZE_BYTES:
        return JSONResponse(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            content={"detail": "Request payload exceeds maximum allowed size"},
        )

    # Rate limiting per client IP / API key
    client_id = request.headers.get("X-API-Key") or (request.client.host if request.client else "unknown")
    allowed, remaining = cache_client.allow_request(client_id, settings.RATE_LIMIT_PER_MINUTE, 60)
    if not allowed:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": "Rate limit exceeded. Please retry shortly."},
        )

    response = await call_next(request)
    response.headers["X-RateLimit-Remaining"] = str(remaining)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


API_PREFIX = "/api/v1"
app.include_router(auth.router, prefix=API_PREFIX)
app.include_router(organizations.router, prefix=API_PREFIX)
app.include_router(projects.router, prefix=API_PREFIX)
app.include_router(agents.router, prefix=API_PREFIX)
app.include_router(firewall.router, prefix=API_PREFIX)
app.include_router(security.router, prefix=API_PREFIX)
app.include_router(evaluation.attacks_router, prefix=API_PREFIX)
app.include_router(evaluation.evaluation_router, prefix=API_PREFIX)
app.include_router(analytics.router, prefix=API_PREFIX)
app.include_router(integrations.router, prefix=API_PREFIX)
app.include_router(hf_benchmark.router, prefix=API_PREFIX)
app.include_router(investigation.router, prefix=API_PREFIX)


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "agent-firewall", "version": "1.0.0"}


@app.websocket("/ws/security-events")
async def security_events_ws(
    websocket: WebSocket,
    organization_id: str = Query(...),
    token: str = Query(...),
):
    # Authenticate JWT and enforce tenant membership before accepting WebSocket
    try:
        payload = decode_token(token)
        if payload.get("type") != "access":
            await websocket.close(code=1008)
            return
        user_id = payload.get("sub")
        db = SessionLocal()
        try:
            membership = (
                db.query(OrganizationMember)
                .filter(OrganizationMember.organization_id == organization_id, OrganizationMember.user_id == user_id)
                .first()
            )
            if not membership and not payload.get("is_super_admin"):
                await websocket.close(code=1008)
                return
        finally:
            db.close()
    except jwt.PyJWTError:
        await websocket.close(code=1008)
        return

    await ws_manager.connect(organization_id, websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(organization_id, websocket)
