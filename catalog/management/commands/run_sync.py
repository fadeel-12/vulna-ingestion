"""Management command for scheduled delta ingestion: python manage.py run_sync."""

from django.core.management.base import BaseCommand
from catalog.services import SyncOrchestrator


class Command(BaseCommand):
    help = "Run vulnerability delta ingestion across configured external sources."

    def add_arguments(self, parser):
        parser.add_argument(
            "--sources",
            nargs="+",
            choices=["nvd", "ghsa", "osv", "epss", "kev"],
            help="Optional subset of sources to sync.",
        )
        parser.add_argument(
            "--days-back",
            type=int,
            default=1,
            help="Fallback delta window in days when no checkpoint exists.",
        )

    def handle(self, *args, **options):
        summary = SyncOrchestrator().run(
            sources=options.get("sources"),
            days_back=options.get("days_back", 1),
        )
        self.stdout.write(self.style.SUCCESS(f"Sync completed: {summary}"))
