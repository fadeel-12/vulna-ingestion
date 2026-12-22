"""Management command: python manage.py setup_stream."""

import asyncio

from django.conf import settings
from django.core.management.base import BaseCommand

from catalog.streams import STREAM_NAME, ensure_stream


class Command(BaseCommand):
    help = "Create or update the JetStream stream used by the relay."

    def handle(self, *args, **options):
        result = asyncio.run(self._run())
        self.stdout.write(f"Stream {STREAM_NAME} {result}")

    async def _run(self) -> str:
        import nats

        nc = await nats.connect(settings.NATS_URL, connect_timeout=2)
        try:
            return await ensure_stream(nc.jetstream())
        finally:
            await nc.drain()