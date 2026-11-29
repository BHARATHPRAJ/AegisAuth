from fastapi import APIRouter, Request
from sqlalchemy.exc import SQLAlchemyError

from app.database import REAL_BLOCK_EVENT_TYPES, SIMULATION_EVENT_TYPES, SecurityEventStore

router = APIRouter(include_in_schema=False)


async def blocked_bot_attempt_total(request: Request) -> int | None:
    if not request.app.state.bot_attempt_metrics_available:
        return None
    store: SecurityEventStore = request.app.state.security_event_store
    try:
        return await store.total(event_types=REAL_BLOCK_EVENT_TYPES)
    except SQLAlchemyError:
        request.app.state.bot_attempt_metrics_available = False
        return None


@router.get("/api/metrics/blocked-bot-attempts")
async def blocked_bot_attempts_metric(request: Request) -> dict[str, int | None]:
    return {"blocked_bot_attempts": await blocked_bot_attempt_total(request)}


@router.get("/api/metrics/blocked-bot-attempts/history")
async def blocked_bot_attempts_history(request: Request) -> dict[str, list[dict[str, int]] | None]:
    if not request.app.state.bot_attempt_metrics_available:
        return {"history": None, "simulation_history": None}
    store: SecurityEventStore = request.app.state.security_event_store
    try:
        return {
            "history": await store.history(hours=24, event_types=REAL_BLOCK_EVENT_TYPES),
            "simulation_history": await store.history(hours=24, event_types=SIMULATION_EVENT_TYPES),
        }
    except SQLAlchemyError:
        request.app.state.bot_attempt_metrics_available = False
        return {"history": None, "simulation_history": None}


@router.get("/api/metrics/simulated-requests")
async def simulated_request_total(request: Request) -> dict[str, int | None]:
    if not request.app.state.bot_attempt_metrics_available:
        return {"simulated_requests": None}
    store: SecurityEventStore = request.app.state.security_event_store
    try:
        return {"simulated_requests": await store.total(event_types=SIMULATION_EVENT_TYPES)}
    except SQLAlchemyError:
        request.app.state.bot_attempt_metrics_available = False
        return {"simulated_requests": None}
