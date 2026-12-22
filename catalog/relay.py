"""Outbox relay: publishes pending outbox events and marks them as sent."""

import logging
from typing import Callable
from django.utils import timezone
from catalog.models import OutboxEvent
logger = logging.getLogger(__name__)
MAX_ATTEMPTS = 5


class BrokerUnavailable(Exception):  # NEW
    """The broker (NATS) is down. Not the event's fault: no attempt is counted."""


def send_pending(
    publish: Callable[[OutboxEvent], None],
    batch_size: int = 100,
    max_attempts: int = MAX_ATTEMPTS,
) -> int:
    """Publish up to batch_size pending events, oldest first. Returns how many were sent."""
    pending = OutboxEvent.objects.filter(
        sent_at__isnull=True, failed_at__isnull=True
    ).order_by("created_at")[:batch_size]

    sent = 0
    for event in pending:
        try:
            publish(event)
        except BrokerUnavailable as exc:  # NEW
            logger.warning("Broker unavailable, stopping this batch: %s", exc)
            break
        except Exception as exc:
            event.attempts += 1
            event.last_error = str(exc)[:1000]
            if event.attempts >= max_attempts:
                event.failed_at = timezone.now()
                logger.error("Outbox event %s for %s is dead after %d attempts: %s",
                             event.event_id, event.cve_id, event.attempts, exc)
            else:
                logger.warning("Outbox event %s for %s failed (attempt %d): %s",
                               event.event_id, event.cve_id, event.attempts, exc)
            event.save(update_fields=["attempts", "last_error", "failed_at"])
            continue

        event.sent_at = timezone.now()
        event.save(update_fields=["sent_at"])
        sent += 1
    return sent