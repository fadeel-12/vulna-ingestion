"""Canonical vulnerability catalog, SemVer ranges, and sync checkpoints."""
import uuid
from django.db import models

class Vulnerability(models.Model):
    """Canonical vulnerability record merged by CVE ID."""

    cve_id = models.CharField(max_length=32, primary_key=True)
    description = models.TextField(blank=True, default="")
    cvss_score = models.FloatField(null=True, blank=True)
    cvss_vector = models.CharField(max_length=128, blank=True, default="")
    cvss_severity = models.CharField(max_length=16, blank=True, default="")
    cwe_ids = models.JSONField(default=list, blank=True)

    # Threat intelligence fields (FIRST EPSS & CISA KEV)
    epss_score = models.FloatField(null=True, blank=True)
    epss_percentile = models.FloatField(null=True, blank=True)
    is_kev = models.BooleanField(default=False)
    kev_date_added = models.DateField(null=True, blank=True)
    kev_due_date = models.DateField(null=True, blank=True)

    published_at = models.DateTimeField(null=True, blank=True)
    source_updated_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True, db_index=True)

    class Meta:
        db_table = "vulnerabilities"
        ordering = ["-updated_at", "cve_id"]

    def __str__(self) -> str:
        return self.cve_id


class VulnerabilityRange(models.Model):
    """Affected package ecosystem and SemVer range interval for a CVE."""

    vulnerability = models.ForeignKey(
        Vulnerability,
        on_delete=models.CASCADE,
        related_name="ranges",
        db_column="cve_id",
    )
    ecosystem = models.CharField(max_length=64, db_index=True)
    package_name = models.CharField(max_length=255, db_index=True)
    purl = models.CharField(max_length=512, blank=True, default="")
    introduced = models.CharField(max_length=128, blank=True, default="")
    fixed = models.CharField(max_length=128, blank=True, default="")
    last_affected = models.CharField(max_length=128, blank=True, default="")
    raw_range = models.CharField(max_length=255, blank=True, default="")
    source = models.CharField(max_length=32, default="osv")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "vulnerability_ranges"
        constraints = [
            models.UniqueConstraint(
                fields=["vulnerability", "ecosystem", "package_name", "introduced", "fixed", "last_affected", "raw_range"],
                name="uq_vuln_range_dedup",
            )
        ]

    def __str__(self) -> str:
        return f"{self.vulnerability_id}: {self.ecosystem}/{self.package_name}"


class IngestionCheckpoint(models.Model):
    """Tracks delta sync progress, health, and cursor per external source."""

    class Status(models.TextChoices):
        IDLE = "IDLE", "Idle"
        RUNNING = "RUNNING", "Running"
        SUCCESS = "SUCCESS", "Success"
        FAILED = "FAILED", "Failed"

    source = models.CharField(max_length=32, primary_key=True)
    last_synced_at = models.DateTimeField(null=True, blank=True)
    cursor = models.CharField(max_length=255, blank=True, default="")
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.IDLE)
    records_processed = models.IntegerField(default=0)
    last_error = models.TextField(blank=True, default="")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "ingestion_checkpoints"
        ordering = ["source"]

    def __str__(self) -> str:
        return f"{self.source} ({self.status})"


class OutboxEvent(models.Model):
    """Event waiting to be published. Written in the same transaction as the data change."""

    event_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    event_type = models.CharField(max_length=64)
    cve_id = models.CharField(max_length=32, db_index=True)
    payload = models.JSONField()
    created_at = models.DateTimeField(auto_now_add=True)
    sent_at = models.DateTimeField(null=True, blank=True, db_index=True)
    attempts = models.IntegerField(default=0)
    last_error = models.TextField(blank=True, default="")
    failed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "ingestion_outbox"
        ordering = ["created_at"]

    def __str__(self) -> str:
        return f"{self.event_type} {self.cve_id} ({'sent' if self.sent_at else 'pending'})"