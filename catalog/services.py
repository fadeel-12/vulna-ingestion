"""Sync orchestration, CVE entity resolution, and checkpoint management."""

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from django.db import transaction
from django.utils import timezone as dj_timezone

from catalog.connectors import (
    EpssConnector,
    GhsaConnector,
    KevConnector,
    NvdConnector,
    OsvConnector,
)
from catalog.events import VulnEventPublisher
from catalog.models import IngestionCheckpoint, OutboxEvent, Vulnerability, VulnerabilityRange

logger = logging.getLogger(__name__)

ALL_SOURCES = ("nvd", "ghsa", "osv", "epss", "kev")
NVD_OVERLAP = timedelta(minutes=5)  # NVD indexing safety margin


class SyncOrchestrator:
    """Coordinates delta ingestion from all 5 sources and merges by CVE ID."""

    def __init__(
        self,
        nvd: NvdConnector | None = None,
        ghsa: GhsaConnector | None = None,
        osv: OsvConnector | None = None,
        epss: EpssConnector | None = None,
        kev: KevConnector | None = None,
        publisher: VulnEventPublisher | None = None,
    ):
        self.nvd = nvd or NvdConnector()
        self.ghsa = ghsa or GhsaConnector()
        self.osv = osv or OsvConnector()
        self.epss = epss or EpssConnector()
        self.kev = kev or KevConnector()
        self.publisher = publisher or VulnEventPublisher()

    def run(self, sources: list[str] | None = None, days_back: int = 1) -> dict[str, Any]:
        selected = sources or list(ALL_SOURCES)
        summary: dict[str, Any] = {}
        ingested_cves: list[str] = []

        if "nvd" in selected:
            count, cves = self._sync_nvd(days_back)
            summary["nvd"] = count
            ingested_cves.extend(cves)

        if "ghsa" in selected:
            count, cves = self._sync_ghsa(days_back)
            summary["ghsa"] = count
            ingested_cves.extend(cves)

        if "osv" in selected:
            target_cves = list(dict.fromkeys(ingested_cves)) or list(
                Vulnerability.objects.order_by("-updated_at").values_list("cve_id", flat=True)[:100]
            )
            summary["osv"] = self._sync_osv(target_cves)

        if "epss" in selected:
            target_cves = list(dict.fromkeys(ingested_cves)) or list(
                Vulnerability.objects.order_by("-updated_at").values_list("cve_id", flat=True)[:500]
            )
            summary["epss"] = self._sync_epss(target_cves)

        if "kev" in selected:
            summary["kev"] = self._sync_kev()

        return summary

    def _get_checkpoint(self, source: str) -> IngestionCheckpoint:
        cp, _ = IngestionCheckpoint.objects.get_or_create(source=source)
        return cp

    def _mark_running(self, source: str) -> IngestionCheckpoint:
        cp = self._get_checkpoint(source)
        cp.status = IngestionCheckpoint.Status.RUNNING
        cp.last_error = ""
        cp.save(update_fields=["status", "last_error", "updated_at"])
        return cp

    def _mark_success(self, cp: IngestionCheckpoint, count: int, synced_at: datetime) -> None:
        cp.status = IngestionCheckpoint.Status.SUCCESS
        cp.last_synced_at = synced_at
        cp.records_processed = count
        cp.last_error = ""
        cp.save(update_fields=["status", "last_synced_at", "records_processed", "last_error", "updated_at"])

    def _mark_failed(self, cp: IngestionCheckpoint, exc: Exception) -> None:
        cp.status = IngestionCheckpoint.Status.FAILED
        cp.last_error = str(exc)
        cp.save(update_fields=["status", "last_error", "updated_at"])

    def _sync_nvd(self, days_back: int) -> tuple[int, list[str]]:
        cp = self._mark_running("nvd")
        now = dj_timezone.now()
        start_dt = cp.last_synced_at or (now - timedelta(days=days_back))
        if cp.last_synced_at:
            start_dt = cp.last_synced_at - NVD_OVERLAP
        else:
            start_dt = now - timedelta(days=days_back)
        cves: list[str] = []
        try:
            records = self.nvd.fetch_delta(start_dt, now)
            for rec in records:
                ranges_count = self._upsert_vulnerability(rec, source="nvd")
                cves.append(rec["cve_id"])
            self._mark_success(cp, len(records), now)
            return len(records), cves
        except Exception as exc:
            logger.exception("NVD sync failed")
            self._mark_failed(cp, exc)
            return 0, cves

    def _sync_ghsa(self, days_back: int) -> tuple[int, list[str]]:
        cp = self._mark_running("ghsa")
        now = dj_timezone.now()
        start_dt = cp.last_synced_at or (now - timedelta(days=days_back))
        cves: list[str] = []
        try:
            records = self.ghsa.fetch_delta(start_dt)
            for rec in records:
                ranges_count = self._upsert_vulnerability(rec, source="ghsa")
                cves.append(rec["cve_id"])
            self._mark_success(cp, len(records), now)
            return len(records), cves
        except Exception as exc:
            logger.exception("GHSA sync failed")
            self._mark_failed(cp, exc)
            return 0, cves

    def _sync_osv(self, cve_ids: list[str]) -> int:
        cp = self._mark_running("osv")
        now = dj_timezone.now()
        processed = 0
        try:
            for cve_id in cve_ids:
                rec = self.osv.fetch_for_cve(cve_id)
                if not rec:
                    continue
                ranges_count = self._upsert_vulnerability(rec, source="osv")
                processed += 1
            self._mark_success(cp, processed, now)
            return processed
        except Exception as exc:
            logger.exception("OSV sync failed")
            self._mark_failed(cp, exc)
            return processed

    def _sync_epss(self, cve_ids: list[str]) -> int:
        cp = self._mark_running("epss")
        now = dj_timezone.now()
        try:
            records = self.epss.fetch_for_cves(cve_ids)
            updated = 0
            for rec in records:
                vuln, changed = self._upsert_threat(rec)
                if changed:
                 updated += 1
            self._mark_success(cp, updated, now)
            return updated
        except Exception as exc:
            logger.exception("EPSS sync failed")
            self._mark_failed(cp, exc)
            return 0

    def _sync_kev(self) -> int:
        cp = self._mark_running("kev")
        now = dj_timezone.now()
        try:
            records = self.kev.fetch_catalog()
            updated = 0
            for rec in records:
                vuln, changed = self._upsert_threat(rec)
                if changed:
                  updated += 1
            self._mark_success(cp, updated, now)
            return updated
        except Exception as exc:
            logger.exception("KEV sync failed")
            self._mark_failed(cp, exc)
            return 0

    @transaction.atomic
    def _upsert_vulnerability(self, rec: dict[str, Any], source: str) -> int:
        """Idempotently merge core CVE metadata and SemVer ranges by cve_id."""
        cve_id = rec["cve_id"]
        vuln, created = Vulnerability.objects.get_or_create(cve_id=cve_id)
        tracked = ("description", "cvss_score", "cvss_vector", "cvss_severity",
                   "cwe_ids", "published_at", "source_updated_at")
        before = {f: getattr(vuln, f) for f in tracked}

        if rec.get("description") and (not vuln.description or source == "nvd"):
            vuln.description = rec["description"]
        if rec.get("cvss_score") is not None and (vuln.cvss_score is None or source == "nvd"):
            vuln.cvss_score = rec["cvss_score"]
            vuln.cvss_vector = rec.get("cvss_vector", "") or vuln.cvss_vector
            vuln.cvss_severity = rec.get("cvss_severity", "") or vuln.cvss_severity
        if rec.get("cwe_ids"):
            merged_cwes = list(dict.fromkeys([*(vuln.cwe_ids or []), *rec["cwe_ids"]]))
            vuln.cwe_ids = merged_cwes
        if rec.get("published_at") and (vuln.published_at is None or source == "nvd"):
            vuln.published_at = rec["published_at"]
        if rec.get("source_updated_at"):
            vuln.source_updated_at = rec["source_updated_at"]
        changed = created or any(getattr(vuln, f) != before[f] for f in tracked)
        if changed:
            vuln.save()

        ranges = rec.get("ranges", [])
        for r in ranges:
            _, range_created = VulnerabilityRange.objects.get_or_create(
                vulnerability=vuln,
                ecosystem=r.get("ecosystem", ""),
                package_name=r.get("package_name", ""),
                introduced=r.get("introduced", ""),
                fixed=r.get("fixed", ""),
                last_affected=r.get("last_affected", ""),
                raw_range=r.get("raw_range", ""),
                defaults={
                    "purl": r.get("purl", ""),
                    "source": r.get("source", source),
                },
            )
            if range_created:
                changed = True

        if changed:
            OutboxEvent.objects.create(
                event_type="vuln.cve.ingested",
                cve_id=cve_id,
                payload={"cve_id": cve_id, "source": source, "ranges_count": len(ranges)},
            )
        return len(ranges)
    
    @transaction.atomic
    def _upsert_threat(self, rec: dict[str, Any]) -> tuple[Vulnerability, bool]:
        """Update EPSS/KEV fields and return (vuln, changed)."""
        vuln, created = Vulnerability.objects.get_or_create(cve_id=rec["cve_id"])
        changed = created

        if "epss_score" in rec and rec["epss_score"] is not None:
            if vuln.epss_score != rec["epss_score"] or vuln.epss_percentile != rec.get("epss_percentile"):
                vuln.epss_score = rec["epss_score"]
                vuln.epss_percentile = rec.get("epss_percentile")
                changed = True

        if rec.get("is_kev") and not vuln.is_kev:
            vuln.is_kev = True
            vuln.kev_date_added = rec.get("kev_date_added")
            vuln.kev_due_date = rec.get("kev_due_date")
            changed = True
        elif rec.get("description") and not vuln.description:
            vuln.description = rec["description"]

        if changed:
            vuln.save()
            OutboxEvent.objects.create(
                event_type="vuln.threat.updated",
                cve_id=vuln.cve_id,
                payload={
                    "cve_id": vuln.cve_id,
                    "epss_score": vuln.epss_score,
                    "epss_percentile": vuln.epss_percentile,
                    "is_kev": vuln.is_kev,
                },
            )
        return vuln, changed
