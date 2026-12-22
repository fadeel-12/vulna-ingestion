"""Management command for scheduled ingestion: python manage.py run_scheduler."""

import logging
import time

from django.conf import settings
from django.core.management.base import BaseCommand
from django.utils import timezone

from catalog.models import IngestionCheckpoint
from catalog.scheduler import due_sources
from catalog.services import SyncOrchestrator

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Run every source on its own interval (or all once with --once)."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="Run every source one time, then exit.")
        parser.add_argument("--tick", type=float, default=60.0, help="Seconds between due checks.")

    def handle(self, *args, **options):
        intervals = settings.SYNC_INTERVALS
        last_run = {
            cp.source: cp.last_synced_at
            for cp in IngestionCheckpoint.objects.filter(source__in=intervals)
        }
        try:
            while True:
                if options["once"]:
                    due = list(intervals)
                else:
                    due = due_sources(last_run, intervals, timezone.now())
                for source in due:
                    self._run_source(source)
                    last_run[source] = timezone.now()
                if options["once"]:
                    break
                time.sleep(options["tick"])
        except KeyboardInterrupt:
            self.stdout.write("Scheduler stopped")

    def _run_source(self, source: str) -> None:
        try:
            summary = SyncOrchestrator().run(sources=[source])
            self.stdout.write(f"[{source}] ok: {summary}")
        except Exception as exc:
            logger.exception("Scheduled sync for %s failed", source)
            self.stdout.write(f"[{source}] failed: {exc}")