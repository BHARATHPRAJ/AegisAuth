from hmac import compare_digest

from fastapi import APIRouter, HTTPException, Request
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from app.config import get_settings
from app.database import Database, SecurityEvent, purge_expired_events

settings = get_settings()
router = APIRouter()


@router.get("/health/live", tags=["health"])
async def liveness() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/health/ready", tags=["health"])
async def readiness(request: Request) -> dict[str, str]:
    database: Database | None = getattr(request.app.state, "database", None)
    if database is None:
        raise HTTPException(status_code=503, detail="Database unavailable")
    try:
        async with database.engine.connect() as connection:
            await connection.execute(select(SecurityEvent.id).limit(1))
        if settings.app_env == "production":
            redis: Redis | None = getattr(request.app.state, "redis", None)
            if redis is None:
                raise HTTPException(status_code=503, detail="Redis unavailable")
            await redis.ping()
    except (SQLAlchemyError, RedisError) as exc:
        raise HTTPException(status_code=503, detail="Dependency unavailable") from exc
    return {"status": "ready"}


@router.get("/internal/cron/retention", include_in_schema=False)
async def retention_cron(request: Request) -> dict[str, int]:
    # Vercel Cron sends "Authorization: Bearer $CRON_SECRET".
    if not settings.cron_secret:
        raise HTTPException(status_code=404)
    expected = f"Bearer {settings.cron_secret}".encode()
    if not compare_digest(request.headers.get("authorization", "").encode(), expected):
        raise HTTPException(status_code=401, detail="Unauthorized")
    try:
        removed = await purge_expired_events(
            request.app.state.security_event_store,
            settings.security_event_retention_days,
            settings.simulation_event_retention_days,
        )
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=503, detail="Retention sweep failed") from exc
    return {"removed": removed}
