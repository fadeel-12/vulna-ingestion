"""Sliding-window rate limiter and HTTP retry helper for external APIs."""

import logging
import threading
import time
from collections import deque
from typing import Any
import requests

logger = logging.getLogger(__name__)


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter (e.g., 5 requests per 30s for NVD)."""

    def __init__(self, max_calls: int, period_seconds: float):
        self.max_calls = max_calls
        self.period_seconds = period_seconds
        self._calls: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                while self._calls and now - self._calls[0] >= self.period_seconds:
                    self._calls.popleft()
                if len(self._calls) < self.max_calls:
                    self._calls.append(now)
                    return
                wait_for = self.period_seconds - (now - self._calls[0])
            if wait_for > 0:
                time.sleep(wait_for)


def request_with_retry(
    session: requests.Session,
    method: str,
    url: str,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    max_retries: int = 3,
    timeout: float = 30.0,
    **kwargs: Any,
) -> requests.Response:
    """Execute an HTTP request respecting rate limits and retrying transient errors."""
    last_exc: Exception | None = None
    for attempt in range(max_retries + 1):
        if rate_limiter is not None:
            rate_limiter.acquire()
        try:
            resp = session.request(method, url, timeout=timeout, **kwargs)
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < max_retries:
                retry_after = float(resp.headers.get("Retry-After", 2 ** (attempt + 1)))
                logger.warning("HTTP %s from %s; retrying in %.1fs", resp.status_code, url, retry_after)
                time.sleep(retry_after)
                continue
            resp.raise_for_status()
            return resp
        except requests.RequestException as exc:
            last_exc = exc
            if attempt < max_retries:
                backoff = 2 ** (attempt + 1)
                logger.warning("Request error for %s (%s); retrying in %ss", url, exc, backoff)
                time.sleep(backoff)
            else:
                raise
    raise RuntimeError(f"Unreachable retry failure for {url}") from last_exc
