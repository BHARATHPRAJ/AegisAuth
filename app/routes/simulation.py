from random import SystemRandom

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy.exc import SQLAlchemyError

from app.browser_protection import assess_browser, honeypot_assessment
from app.config import get_settings
from app.database import SecurityEventStore
from app.schemas import BrowserTelemetry, SimulationBatchRequest
from app.web_security import enforce_browser_rate_limit, enforce_rate_limit

settings = get_settings()
router = APIRouter(include_in_schema=False)

# Shared by every caller: bounds total simulation rows written per window across all IPs.
SIMULATION_GLOBAL_IDENTITY = "simulation:global-batches"


def assess_telemetry(telemetry: BrowserTelemetry) -> dict[str, object]:
    if telemetry.honeypot_filled:
        return honeypot_assessment()
    return assess_browser(telemetry.model_dump(), settings.browser_risk_threshold)


@router.post("/api/simulate/browser-risk")
async def simulate_browser_risk(request: Request, telemetry: BrowserTelemetry) -> dict[str, object]:
    await enforce_browser_rate_limit(request)
    trace = [
        {
            "stage": "validation",
            "status": "ok",
            "message": f"Telemetry validated ({len(telemetry.model_dump())} fields).",
        },
        {
            "stage": "rate-limit",
            "status": "ok",
            "message": "Browser simulation rate limit passed.",
        },
    ]
    assessment = assess_telemetry(telemetry)
    if telemetry.honeypot_filled:
        trace.extend(
            [
                {
                    "stage": "honeypot",
                    "status": "blocked",
                    "message": "Hidden honeypot field filled; risk scoring skipped.",
                },
                {
                    "stage": "policy",
                    "status": "blocked",
                    "message": "Hard-block policy applied to honeypot submission.",
                },
            ]
        )
        return {**assessment, "trace": trace}

    blocked = assessment["score"] >= settings.browser_risk_threshold
    trace.extend(
        [
            {
                "stage": "honeypot",
                "status": "clear",
                "message": "No hidden honeypot value detected.",
            },
            {
                "stage": "scoring",
                "status": "ok",
                "message": (
                    f"Risk score calculated: {assessment['score']}/100 "
                    f"from {len(assessment['signals'])} signal(s)."
                ),
            },
            {
                "stage": "policy",
                "status": "blocked" if blocked else "allowed",
                "message": (
                    f"Threshold {settings.browser_risk_threshold}; "
                    f"decision: {assessment['decision']}."
                ),
            },
        ]
    )
    return {**assessment, "trace": trace}


def random_simulation_telemetry(
    profile: str,
    custom_signals: BrowserTelemetry | None,
    randomizer: SystemRandom,
) -> tuple[str, BrowserTelemetry]:
    if profile == "random":
        profile = randomizer.choice(("human", "headless", "form_filler"))
    if profile == "custom" and custom_signals is not None:
        return profile, custom_signals
    if profile == "human":
        return profile, BrowserTelemetry(
            webdriver=False,
            interaction_ms=randomizer.randint(250, 2500),
            interaction_events=randomizer.randint(1, 8),
            plugin_count=randomizer.randint(2, 8),
            viewport_width=randomizer.randint(1024, 1920),
            viewport_height=randomizer.randint(680, 1200),
        )
    if profile == "form_filler":
        return profile, BrowserTelemetry(
            webdriver=False,
            interaction_ms=randomizer.randint(10, 90),
            interaction_events=0,
            plugin_count=randomizer.randint(1, 6),
            viewport_width=1365,
            viewport_height=768,
            honeypot_filled=True,
        )
    return profile, BrowserTelemetry(
        webdriver=True,
        interaction_ms=randomizer.randint(5, 90),
        interaction_events=0,
        plugin_count=0,
        viewport_width=randomizer.choice((0, 320, 8000)),
        viewport_height=randomizer.choice((0, 240, 8000)),
    )


@router.post("/api/simulate/batch")
async def simulate_request_batch(
    request: Request,
    batch: SimulationBatchRequest,
) -> dict[str, object]:
    await enforce_browser_rate_limit(request)
    if batch.profile == "custom" and batch.custom_signals is None:
        raise HTTPException(
            status_code=422, detail="Custom signals are required for a custom batch"
        )
    await enforce_rate_limit(request, "simulation_rate_limiter", SIMULATION_GLOBAL_IDENTITY)

    randomizer = SystemRandom()
    results: list[dict[str, object]] = []
    event_rows: list[tuple[int, bool]] = []
    for index in range(batch.count):
        profile, telemetry = random_simulation_telemetry(
            batch.profile,
            batch.custom_signals,
            randomizer,
        )
        assessment = assess_telemetry(telemetry)
        blocked = assessment["score"] >= settings.browser_risk_threshold
        event_rows.append((int(assessment["score"]), blocked))
        results.append(
            {
                "request": index + 1,
                "profile": profile,
                "score": assessment["score"],
                "level": assessment["level"],
                "decision": assessment["decision"],
                "blocked": blocked,
                "signals": assessment["signals"],
            }
        )

    store: SecurityEventStore = request.app.state.security_event_store
    try:
        await store.record_simulated_requests(event_rows)
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=503, detail="Simulation storage unavailable") from exc

    blocked_count = sum(1 for item in results if item["blocked"])
    trace = [
        {
            "stage": "validation",
            "status": "ok",
            "message": f"Batch accepted: profile={batch.profile}, requests={batch.count}.",
        },
        {
            "stage": "rate-limit",
            "status": "ok",
            "message": "Per-IP and global batch simulation rate limits passed.",
        },
        {
            "stage": "scoring",
            "status": "ok",
            "message": (
                f"Policy evaluated {batch.count} simulated requests "
                f"at threshold {settings.browser_risk_threshold}."
            ),
        },
        {
            "stage": "storage",
            "status": "ok",
            "message": "Simulation totals and history recorded separately from real blocks.",
        },
    ]
    return {
        "request_count": batch.count,
        "blocked_count": blocked_count,
        "allowed_count": batch.count - blocked_count,
        "results": results,
        "trace": trace,
    }
