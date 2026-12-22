"""Plugs the relay uses to send outbox events to a message broker."""

import asyncio
import json

from django.conf import settings
from nats.errors import Error as NatsError  # NEW

from catalog.models import OutboxEvent
from catalog.relay import BrokerUnavailable  # NEW


class NatsOutboxPublisher:
    """Sends one outbox event to NATS JetStream. Errors are raised, never swallowed."""

    def __init__(self, js=None, url: str | None = None):
        self.js = js
        self.url = url or settings.NATS_URL
        self.nc = None
        self.loop = asyncio.new_event_loop()

    def __call__(self, event: OutboxEvent) -> None:
        try:  # NEW
            self.loop.run_until_complete(self._publish(event))
        except (NatsError, OSError) as exc:  # NEW
            raise BrokerUnavailable(str(exc)) from exc

    async def _connect(self) -> None:
        import nats

        self.nc = await nats.connect(self.url, connect_timeout=2)
        self.js = self.nc.jetstream()

    async def _publish(self, event: OutboxEvent) -> None:
        if self.js is None:
            await self._connect()
        body = json.dumps(
            {
                "event_id": str(event.event_id),
                "event_type": event.event_type,
                "cve_id": event.cve_id,
                "created_at": event.created_at.isoformat() if event.created_at else None,
                "payload": event.payload,
            }
        ).encode()
        await self.js.publish(
            event.event_type,
            body,
            headers={"Nats-Msg-Id": str(event.event_id)},
            timeout=2,
        )

    def close(self) -> None:
        if self.nc is not None:
            self.loop.run_until_complete(self.nc.drain())
        self.loop.close()