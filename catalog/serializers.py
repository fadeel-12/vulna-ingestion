"""DRF serializers for vulnerabilities, ranges, and sync status."""

from rest_framework import serializers
from .models import IngestionCheckpoint, Vulnerability, VulnerabilityRange


class VulnerabilityRangeSerializer(serializers.ModelSerializer):
    """Serializer for affected package SemVer ranges."""

    class Meta:
        model = VulnerabilityRange
        fields = [
            "id",
            "ecosystem",
            "package_name",
            "purl",
            "introduced",
            "fixed",
            "last_affected",
            "raw_range",
            "source",
        ]


class VulnerabilitySerializer(serializers.ModelSerializer):
    """Serializer for canonical vulnerability metadata and affected ranges."""

    ranges = VulnerabilityRangeSerializer(many=True, read_only=True)

    class Meta:
        model = Vulnerability
        fields = [
            "cve_id",
            "description",
            "cvss_score",
            "cvss_vector",
            "cvss_severity",
            "cwe_ids",
            "epss_score",
            "epss_percentile",
            "is_kev",
            "kev_date_added",
            "kev_due_date",
            "published_at",
            "source_updated_at",
            "created_at",
            "updated_at",
            "ranges",
        ]


class IngestionCheckpointSerializer(serializers.ModelSerializer):
    """Serializer for per-source sync health and checkpoint status."""

    class Meta:
        model = IngestionCheckpoint
        fields = [
            "source",
            "last_synced_at",
            "cursor",
            "status",
            "records_processed",
            "last_error",
            "updated_at",
        ]


class SyncTriggerSerializer(serializers.Serializer):
    """Request payload for POST /api/v1/admin/sync/trigger."""

    sources = serializers.ListField(
        child=serializers.ChoiceField(choices=["nvd", "ghsa", "osv", "epss", "kev"]),
        required=False,
        help_text="Optional list of sources to sync. Omit to sync all 5 sources.",
    )
    days_back = serializers.IntegerField(
        required=False,
        default=1,
        min_value=1,
        max_value=120,
        help_text="Fallback delta window in days when no checkpoint exists.",
    )
