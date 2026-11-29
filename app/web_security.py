from hmac import compare_digest
from urllib.parse import parse_qs

from fastapi import HTTPException, Request, status
from redis.exceptions import RedisError

from app.config import get_settings
from app.rate_limit import SlidingWindowRateLimiter

settings = get_settings()


def client_ip(request: Request) -> str:
    # ProxyHeadersMiddleware (enabled on Vercel) resolves trusted X-Forwarded-For into this field.
    return request.client.host if request.client else "unknown"


def browser_identity(request: Request) -> str:
    return f"browser:{client_ip(request)}"


async def enforce_rate_limit(request: Request, limiter_name: str, identity: str) -> None:
    limiter: SlidingWindowRateLimiter | None = getattr(request.app.state, limiter_name, None)
    if limiter is None:
        if settings.app_env == "production":
            raise HTTPException(status_code=503, detail="Rate-limit service unavailable")
        return
    try:
        result = await limiter.check(identity)
    except RedisError as exc:
        raise HTTPException(status_code=503, detail="Rate-limit service unavailable") from exc
    if not result.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(result.retry_after)},
        )


async def enforce_browser_rate_limit(request: Request) -> None:
    await enforce_rate_limit(request, "rate_limiter", browser_identity(request))


async def read_form(request: Request) -> dict[str, str]:
    form = parse_qs((await request.body()).decode("utf-8"), keep_blank_values=True)
    return {name: values[0] for name, values in form.items()}


def require_csrf(request: Request, submitted_token: str) -> None:
    expected_token = request.session.get("csrf_token", "")
    if not expected_token or not compare_digest(
        submitted_token.encode("utf-8"), expected_token.encode("utf-8")
    ):
        raise HTTPException(status_code=403, detail="Invalid request")
