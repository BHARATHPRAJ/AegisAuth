import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.sessions import SessionMiddleware
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.config import Settings, get_settings
from app.database import Database, SecurityEventStore, purge_expired_events
from app.m2m_auth import JWTValidator
from app.observability import RequestContextMiddleware, configure_logging
from app.oidc import oauth, oidc_enabled, post_logout_redirect_uri, register_oidc_client
from app.rate_limit import SlidingWindowRateLimiter
from app.routes import auth, health, machine, metrics, pages, simulation
from app.sessions import SESSION_MAX_AGE_SECONDS, SessionRegistry

settings = get_settings()
configure_logging(settings.log_level)
logger = logging.getLogger(__name__)
app_directory = Path(__file__).parent


def validate_production_settings(config: Settings) -> None:
    if config.app_env != "production":
        return

    required = {
        "SESSION_SECRET": config.session_secret,
        "DATABASE_URL": config.database_url,
        "REDIS_URL": config.redis_url,
    }
    missing = [name for name, value in required.items() if not value]
    if missing:
        raise RuntimeError(f"Missing production settings: {', '.join(missing)}")
    if config.session_secret in {
        "development-only-change-this-secret",
        "replace-with-a-random-secret",
    }:
        raise RuntimeError("SESSION_SECRET must not use a development placeholder")
    if len(config.session_secret) < 32:
        raise RuntimeError("SESSION_SECRET must contain at least 32 characters")
    if not config.session_https_only:
        raise RuntimeError("SESSION_HTTPS_ONLY must be enabled in production")
    if not config.redis_url.startswith("rediss://"):
        raise RuntimeError("REDIS_URL must use TLS in production")
    if urlsplit(config.database_url).scheme not in {"postgres", "postgresql", "postgresql+asyncpg"}:
        raise RuntimeError("DATABASE_URL must use PostgreSQL in production")
    if config.vercel and (not config.cron_secret or len(config.cron_secret) < 16):
        raise RuntimeError("CRON_SECRET (at least 16 characters) is required on Vercel")

    if config.oidc_issuer_url and urlsplit(config.oidc_issuer_url).scheme != "https":
        raise RuntimeError("OIDC_ISSUER_URL must use HTTPS in production")

    oidc_client_settings = (
        config.oidc_metadata_url,
        config.oidc_client_id,
        config.oidc_client_secret,
    )
    if any(oidc_client_settings) and not all(oidc_client_settings):
        raise RuntimeError(
            "OIDC metadata URL, client ID, and client secret must be configured together"
        )
    if all(oidc_client_settings):
        if not config.oidc_issuer_url:
            raise RuntimeError("OIDC_ISSUER_URL is required when OIDC is configured")
        for name, value in (
            ("OIDC_METADATA_URL", config.oidc_metadata_url),
            ("OIDC_REDIRECT_URI", config.oidc_redirect_uri),
            ("OIDC_POST_LOGOUT_REDIRECT_URI", post_logout_redirect_uri(config)),
        ):
            if urlsplit(value).scheme != "https":
                raise RuntimeError(f"{name} must use HTTPS in production")

    if config.jwks_url or config.jwt_audience:
        if not config.oidc_issuer_url or not config.jwks_url or not config.jwt_audience:
            raise RuntimeError(
                "OIDC_ISSUER_URL, JWKS_URL, and JWT_AUDIENCE must be configured together"
            )
        if urlsplit(config.jwks_url).scheme != "https":
            raise RuntimeError("JWKS_URL must use HTTPS in production")


async def retain_security_events(store: SecurityEventStore, config: Settings) -> None:
    while True:
        try:
            removed = await purge_expired_events(
                store,
                config.security_event_retention_days,
                config.simulation_event_retention_days,
            )
        except SQLAlchemyError:
            logger.exception("retention.sweep_failed")
        else:
            if removed:
                logger.info("retention.sweep_completed", extra={"removed": removed})
        await asyncio.sleep(24 * 60 * 60)


@asynccontextmanager
async def lifespan(application: FastAPI):
    validate_production_settings(settings)

    database_url = settings.database_url
    if not database_url:
        if settings.app_env == "production":
            raise RuntimeError("DATABASE_URL is required in production")
        database_url = "sqlite+aiosqlite:///./aegisauth.db"
    database = Database(database_url)
    await database.initialize(create_schema=settings.app_env != "production")
    state = application.state
    state.database = database
    state.security_event_store = SecurityEventStore(database.sessions)
    state.bot_attempt_metrics_available = True
    state.jwt_validator = None
    state.rate_limiter = None
    state.m2m_ip_rate_limiter = None
    state.simulation_rate_limiter = None
    state.redis = None
    state.http_client = httpx.AsyncClient(timeout=5.0)

    if settings.jwks_url and settings.oidc_issuer_url and settings.jwt_audience:
        state.jwt_validator = JWTValidator(
            state.http_client,
            settings.jwks_url,
            settings.oidc_issuer_url,
            settings.jwt_audience,
        )

    if oidc_enabled(settings):
        register_oidc_client(oauth, settings)

    if settings.redis_url:
        redis = Redis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=5,
            socket_timeout=5,
            health_check_interval=30,
            max_connections=100,
        )
        try:
            # Serverless cold starts skip this round trip; readiness and fail-closed callers
            # surface an unreachable Redis instead.
            if not settings.vercel:
                await redis.ping()
        except RedisError:
            await redis.aclose()
            if settings.app_env == "production":
                raise RuntimeError("Redis is required but unavailable")
        else:
            window = settings.rate_limit_window_seconds
            state.redis = redis
            state.rate_limiter = SlidingWindowRateLimiter(
                redis, settings.rate_limit_requests, window
            )
            state.m2m_ip_rate_limiter = SlidingWindowRateLimiter(
                redis, settings.m2m_ip_rate_limit_requests, window
            )
            state.simulation_rate_limiter = SlidingWindowRateLimiter(
                redis, settings.simulation_global_batch_limit, window
            )
    state.session_registry = SessionRegistry(state.redis)

    # On Vercel, functions are not long-lived; Vercel Cron calls /internal/cron/retention.
    retention_task = (
        None
        if settings.vercel
        else asyncio.create_task(retain_security_events(state.security_event_store, settings))
    )
    try:
        yield
    finally:
        if retention_task is not None:
            retention_task.cancel()
            try:
                await retention_task
            except asyncio.CancelledError:
                pass
        if state.redis is not None:
            await state.redis.aclose()
        await state.http_client.aclose()
        await database.close()


def form_action_sources(config: Settings) -> str:
    # Browsers apply form-action to redirects after a form POST, including the IdP hop.
    sources = ["'self'"]
    if oidc_enabled(config):
        for url in (config.oidc_issuer_url, config.oidc_metadata_url):
            parts = urlsplit(url)
            origin = f"{parts.scheme}://{parts.netloc}"
            if origin not in sources:
                sources.append(origin)
    return " ".join(sources)


async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault(
        "Content-Security-Policy",
        f"default-src 'self'; base-uri 'self'; form-action {form_action_sources(settings)}; "
        "frame-ancestors 'none'; object-src 'none'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'",
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.url.scheme == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


app = FastAPI(title="AegisAuth", version="0.1.0", lifespan=lifespan)
# Middleware added last runs first.
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.session_secret or "development-only-change-this-secret",
    same_site="lax",
    https_only=settings.session_https_only,
    max_age=SESSION_MAX_AGE_SECONDS,
)
app.middleware("http")(add_security_headers)
app.add_middleware(RequestContextMiddleware)
if settings.vercel:
    # Vercel's edge overwrites X-Forwarded-For, and functions are only reachable through it.
    app.add_middleware(ProxyHeadersMiddleware, trusted_hosts="*")
app.mount("/static", StaticFiles(directory=app_directory / "static"), name="static")
for module in (health, metrics, simulation, auth, pages, machine):
    app.include_router(module.router)
