import secrets
from pathlib import Path
from time import time

from fastapi import APIRouter, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.config import get_settings
from app.oidc import oidc_enabled
from app.routes.metrics import (
    blocked_bot_attempt_total,
    blocked_bot_attempts_history,
    simulated_request_total,
)
from app.sessions import active_user

settings = get_settings()
templates = Jinja2Templates(directory=Path(__file__).resolve().parent.parent / "templates")
router = APIRouter(include_in_schema=False)


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    target = "/" if await active_user(request) else "/#sign-in"
    return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)


@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    target = "/" if await active_user(request) else "/#dashboard"
    return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)


@router.get("/", response_class=HTMLResponse)
async def homepage(request: Request):
    user = await active_user(request)
    if user:
        return templates.TemplateResponse(
            request,
            "home.html",
            {"user": user, "csrf_token": request.session.get("csrf_token", "")},
        )

    csrf_token = request.session.get("csrf_token")
    if not csrf_token:
        csrf_token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = csrf_token
    # Earliest render wins so telemetry from any open tab stays within the observed window.
    request.session.setdefault("form_issued_at", time())

    history_response = await blocked_bot_attempts_history(request)
    demo_login_enabled = settings.app_env == "development" and settings.demo_login_enabled
    provider_enabled = oidc_enabled(settings)
    return templates.TemplateResponse(
        request,
        "portal.html",
        {
            "csrf_token": csrf_token,
            "demo_login_enabled": demo_login_enabled,
            "local_demo_login": demo_login_enabled and not provider_enabled,
            "oidc_enabled": provider_enabled,
            "sign_in_enabled": demo_login_enabled or provider_enabled,
            "blocked_bot_attempts": await blocked_bot_attempt_total(request),
            "history": history_response["history"],
            "simulated_requests": (await simulated_request_total(request))["simulated_requests"],
            "simulation_history": history_response["simulation_history"],
        },
    )
