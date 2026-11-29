import logging
import secrets
from time import time

from authlib.integrations.base_client.errors import OAuthError
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

from app.browser_protection import browser_risk_score, honeypot_was_filled
from app.config import get_settings
from app.database import LOGIN_SUCCESS_EVENT, SecurityEventStore
from app.oidc import end_session_url, oauth
from app.schemas import BrowserTelemetry
from app.sessions import SessionRegistry
from app.web_security import enforce_browser_rate_limit, read_form, require_csrf

settings = get_settings()
logger = logging.getLogger(__name__)
router = APIRouter(include_in_schema=False)

TELEMETRY_MAX_AGE_SECONDS = 10 * 60
# Allowance for client/server clock and network skew when comparing elapsed times.
TELEMETRY_CLOCK_SLACK_MS = 2_000


async def record_security_event(request: Request, event_type: str, risk_score: int) -> None:
    store: SecurityEventStore = request.app.state.security_event_store
    try:
        await store.record_event(event_type, risk_score)
    except SQLAlchemyError:
        request.app.state.bot_attempt_metrics_available = False
        logger.exception("security_event.write_failed", extra={"event_type": event_type})


async def reject_login(request: Request, reason: str, risk_score: int) -> None:
    await record_security_event(request, reason, risk_score)
    logger.warning("auth.login.blocked", extra={"reason": reason, "risk_score": risk_score})
    raise HTTPException(status_code=403, detail="Request rejected")


async def start_user_session(
    request: Request,
    user: dict[str, str],
    *,
    risk_score: int,
    id_token: str | None = None,
) -> None:
    registry: SessionRegistry = request.app.state.session_registry
    try:
        session_id = await registry.create({"sub": user["sub"], "id_token": id_token or ""})
    except RedisError as exc:
        raise HTTPException(status_code=503, detail="Session service unavailable") from exc
    request.session.clear()
    request.session.update(
        {"user": user, "sid": session_id, "csrf_token": secrets.token_urlsafe(32)}
    )
    await record_security_event(request, LOGIN_SUCCESS_EVENT, risk_score)
    logger.info("auth.login.succeeded", extra={"subject": user["sub"], "risk_score": risk_score})


@router.post("/auth/telemetry")
async def submit_browser_telemetry(request: Request, telemetry: BrowserTelemetry):
    await enforce_browser_rate_limit(request)
    require_csrf(request, request.headers.get("x-csrf-token", ""))
    score = browser_risk_score(telemetry.model_dump())
    issued_at = request.session.get("form_issued_at")
    if isinstance(issued_at, (int, float)) and telemetry.interaction_ms is not None:
        observed_ms = (time() - issued_at) * 1000
        if telemetry.interaction_ms > observed_ms + TELEMETRY_CLOCK_SLACK_MS:
            # The client claims a longer dwell time than the server has seen the form exist.
            score = 100
    request.session["browser_risk"] = {"score": score, "recorded_at": time()}
    return {"status": "recorded"}


@router.post("/auth/login")
async def begin_login(request: Request):
    await enforce_browser_rate_limit(request)
    form = await read_form(request)
    require_csrf(request, form.get("csrf_token", ""))
    # Telemetry is single-use so one benign report cannot cover many attempts.
    telemetry = request.session.pop("browser_risk", None)
    request.session.pop("form_issued_at", None)

    if honeypot_was_filled(form.get("website_confirm", "")):
        await reject_login(request, "honeypot", 100)
    if (
        not isinstance(telemetry, dict)
        or time() - telemetry.get("recorded_at", 0) > TELEMETRY_MAX_AGE_SECONDS
    ):
        await reject_login(request, "missing_telemetry", settings.browser_risk_threshold)
    risk_score = int(telemetry.get("score", 100))
    if risk_score >= settings.browser_risk_threshold:
        await reject_login(request, "risk_score", risk_score)

    client = oauth.create_client("oidc")
    if client is None:
        if settings.app_env == "development" and settings.demo_login_enabled:
            await start_user_session(
                request, {"sub": "local-demo", "name": "Demo User"}, risk_score=risk_score
            )
            return RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
        raise HTTPException(status_code=503, detail="Sign-in provider is not configured")
    request.session["login_risk_score"] = risk_score
    # Authlib generates the PKCE verifier and nonce and keeps them in its state data.
    return await client.authorize_redirect(request, settings.oidc_redirect_uri)


@router.get("/auth/callback")
async def auth_callback(request: Request):
    client = oauth.create_client("oidc")
    if client is None:
        raise HTTPException(status_code=400, detail="Invalid sign-in session")
    try:
        token = await client.authorize_access_token(request)
    except OAuthError as exc:
        logger.warning("auth.callback.failed", extra={"error": exc.error})
        raise HTTPException(status_code=401, detail="Sign-in failed") from exc

    user = token.get("userinfo") or {}
    subject = user.get("sub")
    if not isinstance(subject, str) or not subject:
        raise HTTPException(status_code=401, detail="Identity provider returned no user")

    await start_user_session(
        request,
        {"sub": subject, "name": user.get("name") or user.get("preferred_username") or "there"},
        risk_score=int(request.session.get("login_risk_score", 0)),
        id_token=token.get("id_token"),
    )
    return RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/auth/logout")
async def logout(request: Request):
    form = await read_form(request)
    require_csrf(request, form.get("csrf_token", ""))
    session_id = request.session.get("sid")
    subject = (request.session.get("user") or {}).get("sub")
    record = None
    if isinstance(session_id, str):
        registry: SessionRegistry = request.app.state.session_registry
        try:
            record = await registry.revoke(session_id)
        except RedisError as exc:
            raise HTTPException(status_code=503, detail="Session service unavailable") from exc
    request.session.clear()
    logger.info("auth.logout", extra={"subject": subject})
    provider_logout = await end_session_url(settings, (record or {}).get("id_token"))
    return RedirectResponse(provider_logout or "/login", status_code=status.HTTP_303_SEE_OTHER)
