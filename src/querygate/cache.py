"""Response cache and per-role sliding-window rate limiter backed by Redis with local TTL fallback."""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections import deque
from typing import Any

DEFAULT_ROLE_RPM: dict[str, int] = {
    "viewer": 30,
    "analyst": 60,
    "ops_admin": 120,
}


def make_cache_key(role: str, prompt: str, custom_sql: str | None = None) -> str:
    norm = " ".join((prompt or "").strip().lower().split())
    payload = f"{role}|{norm}|{custom_sql or ''}"
    return "querygate:cache:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


class ResponseCacheAndLimiter:
    """Uses Redis when QUERYGATE_REDIS_URL is configured; falls back cleanly to in-process TTL/deque."""

    def __init__(
        self,
        *,
        redis_url: str | None = None,
        ttl_seconds: int = 120,
        role_rpm: dict[str, int] | None = None,
    ) -> None:
        self.redis_url = (redis_url if redis_url is not None else os.environ.get("QUERYGATE_REDIS_URL", "")).strip()
        self.ttl_seconds = ttl_seconds
        self.role_rpm = dict(role_rpm or DEFAULT_ROLE_RPM)
        self._mem_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._mem_windows: dict[str, deque[float]] = {}
        self._hits = 0
        self._misses = 0
        self._rate_blocks = 0
        self._redis = None
        if self.redis_url:
            import redis

            self._redis = redis.Redis.from_url(self.redis_url, decode_responses=True)

    @property
    def backend_name(self) -> str:
        return "redis" if self._redis is not None else "in_memory"

    def allow_request(self, role: str) -> bool:
        """Check per-role 60s request budget cleanly."""
        limit = self.role_rpm.get(role, 30)
        if self._redis is not None:
            key = f"querygate:rl:{role}:{int(time.time() // 60)}"
            pipe = self._redis.pipeline()
            pipe.incr(key)
            pipe.expire(key, 65)
            cnt, _ = pipe.execute()
            allowed = int(cnt) <= limit
        else:
            now = time.monotonic()
            win = self._mem_windows.setdefault(role, deque())
            while win and (now - win[0]) > 60.0:
                win.popleft()
            if len(win) < limit:
                win.append(now)
                allowed = True
            else:
                allowed = False

        if not allowed:
            self._rate_blocks += 1
        return allowed

    def get_cached(self, key: str) -> dict[str, Any] | None:
        if self._redis is not None:
            raw = self._redis.get(key)
            if raw:
                self._hits += 1
                return json.loads(raw)
            self._misses += 1
            return None

        entry = self._mem_cache.get(key)
        if entry is not None:
            exp, data = entry
            if time.monotonic() <= exp:
                self._hits += 1
                return dict(data)
            del self._mem_cache[key]
        self._misses += 1
        return None

    def set_cached(self, key: str, value: dict[str, Any]) -> None:
        if self._redis is not None:
            self._redis.setex(key, self.ttl_seconds, json.dumps(value, ensure_ascii=False))
            return
        if key not in self._mem_cache and len(self._mem_cache) >= 500:
            self._mem_cache.pop(next(iter(self._mem_cache)))
        self._mem_cache[key] = (time.monotonic() + self.ttl_seconds, dict(value))

    def stats(self) -> dict[str, Any]:
        return {
            "backend": self.backend_name,
            "cache_hits": self._hits,
            "cache_misses": self._misses,
            "rate_limit_blocks": self._rate_blocks,
            "ttl_seconds": self.ttl_seconds,
        }

