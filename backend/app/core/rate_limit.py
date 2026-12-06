import threading
import time
from collections import defaultdict, deque
from typing import Optional

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class CacheAndRateLimiter:
    """Redis-backed cache & sliding-window rate limiter with in-memory fallback."""

    def __init__(self) -> None:
        settings = get_settings()
        self._redis = None
        self._lock = threading.Lock()
        self._memory_store: dict[str, tuple[str, float]] = {}
        self._rate_windows: dict[str, deque[float]] = defaultdict(deque)
        self._revoked_tokens: dict[str, float] = {}

        try:
            import redis  # type: ignore

            client = redis.from_url(settings.REDIS_URL, decode_responses=True, socket_connect_timeout=1)
            client.ping()
            self._redis = client
            logger.info("Connected to Redis cache/rate-limiter")
        except Exception:
            logger.info("Redis unavailable; using local in-memory cache/rate-limiter fallback")

    def get(self, key: str) -> Optional[str]:
        if self._redis is not None:
            try:
                return self._redis.get(key)
            except Exception:
                pass
        with self._lock:
            entry = self._memory_store.get(key)
            if not entry:
                return None
            val, exp = entry
            if exp and time.time() > exp:
                self._memory_store.pop(key, None)
                return None
            return val

    def set(self, key: str, value: str, ttl_seconds: int = 300) -> None:
        if self._redis is not None:
            try:
                self._redis.setex(key, ttl_seconds, value)
                return
            except Exception:
                pass
        with self._lock:
            self._memory_store[key] = (value, time.time() + ttl_seconds if ttl_seconds > 0 else 0.0)

    def revoke_jti(self, jti: str, ttl_seconds: int = 86400 * 7) -> None:
        self.set(f"revoked:{jti}", "1", ttl_seconds=ttl_seconds)

    def is_jti_revoked(self, jti: str) -> bool:
        return self.get(f"revoked:{jti}") == "1"

    def allow_request(self, identifier: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        now = time.time()
        if self._redis is not None:
            try:
                key = f"rl:{identifier}:{int(now // window_seconds)}"
                count = self._redis.incr(key)
                if count == 1:
                    self._redis.expire(key, window_seconds)
                remaining = max(0, limit - int(count))
                return int(count) <= limit, remaining
            except Exception:
                pass
        with self._lock:
            q = self._rate_windows[identifier]
            cutoff = now - window_seconds
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= limit:
                return False, 0
            q.append(now)
            return True, limit - len(q)


cache_client = CacheAndRateLimiter()
