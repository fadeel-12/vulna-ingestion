"""Management command for the outbox relay: python manage.py run_relay."""

import time

from django.core.management.base import BaseCommand

from catalog.publishers import NatsOutboxPublisher
from catalog.relay import send_pending


class Command(BaseCommand):
    help = "Send pending outbox events to NATS JetStream."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="Run one batch and exit.")
        parser.add_argument("--interval", type=float, default=2.0, help="Seconds between batches.")

    def handle(self, *args, **options):
        plug = NatsOutboxPublisher()
        try:
            while True:
                sent = send_pending(plug)
                if sent:
                    self.stdout.write(f"Sent {sent} event(s)")
                if options["once"]:
                    break
                time.sleep(options["interval"])
        except KeyboardInterrupt:
            self.stdout.write("Relay stopped")
        finally:
            plug.close()