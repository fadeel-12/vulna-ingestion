"""REST API views for the Ingestion Service."""

from django.db import connection
from django.utils.dateparse import parse_datetime
from rest_framework import generics, status
from rest_framework.exceptions import ValidationError
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView
from catalog.events import VulnEventPublisher
from catalog.models import IngestionCheckpoint, OutboxEvent, Vulnerability
from catalog.serializers import (
    IngestionCheckpointSerializer,
    SyncTriggerSerializer,
    VulnerabilitySerializer,
)
from catalog.services import ALL_SOURCES, SyncOrchestrator



class HealthCheckView(APIView):
    """GET /api/v1/health - Database check and outbox backlog (pending and dead events)."""

    def get(self, request: Request) -> Response:
        db_ok = True
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
        except Exception:
            db_ok = False

        outbox = None
        if db_ok:
            outbox = {
                "pending": OutboxEvent.objects.filter(
                    sent_at__isnull=True, failed_at__isnull=True
                ).count(),
                "dead": OutboxEvent.objects.filter(failed_at__isnull=False).count(),
            }

        http_status = status.HTTP_200_OK if db_ok else status.HTTP_503_SERVICE_UNAVAILABLE
        return Response(
            {
                "status": "ok" if db_ok else "degraded",
                "database": "up" if db_ok else "down",
                "outbox": outbox,
            },
            status=http_status,
        )

class SyncTriggerView(APIView):
    """POST /api/v1/admin/sync/trigger - Manual or scheduled sync trigger."""

    def post(self, request: Request) -> Response:
        serializer = SyncTriggerSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)

        sources = serializer.validated_data.get("sources")
        days_back = serializer.validated_data.get("days_back", 1)

        orchestrator = SyncOrchestrator()
        summary = orchestrator.run(sources=sources, days_back=days_back)

        checked_sources = sources or list(ALL_SOURCES)
        failed = {
            cp.source: cp.last_error
            for cp in IngestionCheckpoint.objects.filter(
                source__in=checked_sources,
                status=IngestionCheckpoint.Status.FAILED,
            )
        }
        payload = {"status": "completed_with_errors" if failed else "completed", "processed": summary}
        if failed:
            payload["errors"] = failed
        return Response(payload, status=status.HTTP_200_OK)


class SyncStatusView(APIView):
    """GET /api/v1/admin/sync/status - Sync health and checkpoint status."""

    def get(self, request: Request) -> Response:
        for src in ALL_SOURCES:
            IngestionCheckpoint.objects.get_or_create(source=src)
        checkpoints = IngestionCheckpoint.objects.all()
        serializer = IngestionCheckpointSerializer(checkpoints, many=True)
        has_failures = any(cp.status == IngestionCheckpoint.Status.FAILED for cp in checkpoints)
        return Response(
            {
                "healthy": not has_failures,
                "checkpoints": serializer.data,
            },
            status=status.HTTP_200_OK,
        )


class VulnerabilityListView(generics.ListAPIView):
    """GET /api/v1/vulnerabilities - Paginated/delta catalog query by updated_since."""

    serializer_class = VulnerabilitySerializer

    def get_queryset(self):
        queryset = Vulnerability.objects.prefetch_related("ranges").all()
        updated_since = self.request.query_params.get("updated_since")
        if updated_since:
            parsed = parse_datetime(updated_since)
            if parsed is None:
                raise ValidationError({"updated_since": "Invalid ISO-8601 datetime format."})
            queryset = queryset.filter(updated_at__gte=parsed)
        return queryset


class VulnerabilityDetailView(generics.RetrieveAPIView):
    """GET /api/v1/vulnerabilities/{cveId} - Canonical metadata & affected ranges by CVE ID."""

    serializer_class = VulnerabilitySerializer
    queryset = Vulnerability.objects.prefetch_related("ranges").all()
    lookup_field = "cve_id"
    lookup_url_kwarg = "cve_id"
