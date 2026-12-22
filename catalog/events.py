"""Redis Streams event publisher for VULN_INGESTION."""

import json
import logging
from datetime import datetime, timezone
from typing import Any

import redis
from django.conf import settings

logger = logging.getLogger(__name__)


class VulnEventPublisher:
    """Publishes vuln.cve.ingested and vuln.threat.updated to Redis Streams."""

    def __init__(self, redis_url: str | None = None, stream_name: str | None = None):
        self.redis_url = redis_url or settings.REDIS_URL
        self.stream_name = stream_name or settings.VULN_INGESTION_STREAM
        self._client: redis.Redis | None = None

    @property
    def client(self) -> redis.Redis:
        if self._client is None:
            self._client = redis.Redis.from_url(
                self.redis_url,
                decode_responses=True,
                socket_connect_timeout=2,
                socket_timeout=2,
            )
        return self._client

    def publish(self, event_type: str, cve_id: str, payload: dict[str, Any]) -> str | None:
        """Publish an event to VULN_INGESTION; returns stream message ID or None on connection error."""
        message = {
            "event_type": event_type,
            "cve_id": cve_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "payload": json.dumps(payload),
        }
        try:
            msg_id = self.client.xadd(self.stream_name, message)
            logger.info("Published %s for %s to %s (id=%s)", event_type, cve_id, self.stream_name, msg_id)
            return msg_id
        except redis.RedisError as exc:
            logger.warning("Redis unavailable; skipped publishing %s for %s: %s", event_type, cve_id, exc)
            return None

    def publish_cve_ingested(self, cve_id: str, source: str, ranges_count: int) -> str | None:
        return self.publish(
            "vuln.cve.ingested",
            cve_id,
            {"cve_id": cve_id, "source": source, "ranges_count": ranges_count},
        )

    def publish_threat_updated(
        self,
        cve_id: str,
        epss_score: float | None,
        epss_percentile: float | None,
        is_kev: bool,
    ) -> str | None:
        return self.publish(
            "vuln.threat.updated",
            cve_id,
            {
                "cve_id": cve_id,
                "epss_score": epss_score,
                "epss_percentile": epss_percentile,
                "is_kev": is_kev,
            },
        )
