import hashlib
import json
import secrets
from time import monotonic

from fastapi import HTTPException, Request
from redis.asyncio import Redis
from redis.exceptions import RedisError

SESSION_MAX_AGE_SECONDS = 60 * 60


class SessionRegistry:
    """Server-side record of signed-in sessions so a signed cookie can be revoked.

    Uses Redis when configured (required in production); otherwise a per-process
    dictionary that is only suitable for single-process local development.
    """

    def __init__(self, redis: Redis | None, ttl_seconds: int = SESSION_MAX_AGE_SECONDS) -> None:
        self.redis = redis
        self.ttl_seconds = ttl_seconds
        self._local: dict[str, tuple[float, dict[str, str]]] = {}

    @staticmethod
    def _key(session_id: str) -> str:
        digest = hashlib.sha256(session_id.encode("utf-8")).hexdigest()
        return f"aegisauth:session:{digest}"

    async def create(self, data: dict[str, str]) -> str:
        session_id = secrets.token_urlsafe(32)
        key = self._key(session_id)
        if self.redis is not None:
            await self.redis.set(key, json.dumps(data), ex=self.ttl_seconds)
        else:
            self._local[key] = (monotonic() + self.ttl_seconds, data)
        return session_id

    async def is_active(self, session_id: str) -> bool:
        key = self._key(session_id)
        if self.redis is not None:
            return bool(await self.redis.exists(key))
        entry = self._local.get(key)
        if entry is None or entry[0] <= monotonic():
            self._local.pop(key, None)
            return False
        return True

    async def revoke(self, session_id: str) -> dict[str, str] | None:
        key = self._key(session_id)
        if self.redis is not None:
            stored = await self.redis.getdel(key)
            return json.loads(stored) if stored else None
        entry = self._local.pop(key, None)
        return entry[1] if entry and entry[0] > monotonic() else None


async def active_user(request: Request) -> dict[str, str] | None:
    user = request.session.get("user")
    if not user:
        return None
    session_id = request.session.get("sid")
    registry: SessionRegistry = request.app.state.session_registry
    try:
        active = isinstance(session_id, str) and await registry.is_active(session_id)
    except RedisError as exc:
        raise HTTPException(status_code=503, detail="Session service unavailable") from exc
    if not active:
        request.session.clear()
        return None
    return user
