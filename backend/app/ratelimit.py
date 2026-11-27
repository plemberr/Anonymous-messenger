"""Лимиты «скользящее окно» в памяти процесса (приложение запускается одним воркером).

Для нескольких реплик перенесите счётчики в Redis (INCR + EXPIRE) или оставьте лимиты на reverse-proxy.
IP-адреса живут только в оперативной памяти и не пишутся ни в БД, ни в логи.
"""

import time
from collections import defaultdict, deque

from fastapi import Depends, Request

from .auth import get_claims
from .config import settings
from .errors import err


class SlidingWindow:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def _trim(self, key: str, window: float) -> deque[float]:
        q = self._hits[key]
        now = time.monotonic()
        while q and now - q[0] > window:
            q.popleft()
        if not q:
            self._hits.pop(key, None)
            return deque()
        return q

    def count(self, key: str, window: float) -> int:
        return len(self._trim(key, window))

    def hit(self, key: str, window: float) -> None:
        self._trim(key, window)
        self._hits[key].append(time.monotonic())

    def reset(self, key: str) -> None:
        self._hits.pop(key, None)

    def prune(self, window: float) -> None:
        for key in list(self._hits):
            self._trim(key, window)


limiter = SlidingWindow()


def client_ip(request: Request) -> str:
    if settings.trust_proxy_headers:
        real = request.headers.get("x-real-ip")
        if real:
            return real
    return request.client.host if request.client else "unknown"


def rate_limit(name: str, limit: int, window_seconds: int = 60):
    """Зависимость для авторизованных методов: лимит на пользователя."""

    async def dependency(claims: dict = Depends(get_claims)) -> None:
        key = f"{name}:{claims['sub']}"
        if limiter.count(key, window_seconds) >= limit:
            raise err(429, "rate_limited", "Слишком много запросов, попробуйте позже")
        limiter.hit(key, window_seconds)

    return dependency
