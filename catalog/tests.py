"""Tests for Ingestion Service endpoints, connectors, entity merging, and Redis Stream events."""
from django.test import SimpleTestCase
from catalog.connectors.osv import OsvConnector
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch
from django.test import TestCase
from rest_framework.test import APIClient
from catalog.connectors.ghsa import GhsaConnector
from catalog.connectors.nvd import NvdConnector
from catalog.services import SyncOrchestrator
from catalog.models import IngestionCheckpoint, OutboxEvent, Vulnerability, VulnerabilityRange
from unittest.mock import AsyncMock, MagicMock, patch
import json
class IngestionServiceTests(TestCase):
    def setUp(self):
        self.client = APIClient()

    def test_health_endpoint(self):
        resp = self.client.get("/api/v1/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.data["database"], "up")

    def test_health_reports_outbox_backlog_not_redis(self):
        OutboxEvent.objects.create(event_type="vuln.cve.ingested", cve_id="CVE-A", payload={})
        OutboxEvent.objects.create(
            event_type="vuln.cve.ingested", cve_id="CVE-B", payload={},
            failed_at=datetime.now(timezone.utc),
        )
        resp = self.client.get("/api/v1/health")
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("redis", resp.data)
        self.assertEqual(resp.data["outbox"], {"pending": 1, "dead": 1})

    def test_sync_status_initializes_all_five_checkpoints(self):
        resp = self.client.get("/api/v1/admin/sync/status")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.data["healthy"])
        sources = {cp["source"] for cp in resp.data["checkpoints"]}
        self.assertEqual(sources, {"nvd", "ghsa", "osv", "epss", "kev"})

    def test_merge_by_cve_id_and_deduplicate_ranges(self):
        nvd_mock = MagicMock()
        nvd_mock.fetch_delta.return_value = [
            {
                "cve_id": "CVE-2021-44228",
                "description": "NVD description for Log4j",
                "cvss_score": 10.0,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "cvss_severity": "CRITICAL",
                "cwe_ids": ["CWE-502"],
                "published_at": datetime(2021, 12, 10, tzinfo=timezone.utc),
                "source_updated_at": datetime(2021, 12, 14, tzinfo=timezone.utc),
            }
        ]
        osv_mock = MagicMock()
        osv_mock.fetch_for_cve.return_value = {
            "cve_id": "CVE-2021-44228",
            "description": "OSV description",
            "ranges": [
                {
                    "ecosystem": "Maven",
                    "package_name": "org.apache.logging.log4j:log4j-core",
                    "purl": "pkg:maven/org.apache.logging.log4j/log4j-core",
                    "introduced": "2.0-beta9",
                    "fixed": "2.15.0",
                    "last_affected": "",
                    "raw_range": "2.0-beta9..2.15.0",
                    "source": "osv",
                }
            ],
        }
        epss_mock = MagicMock()
        epss_mock.fetch_for_cves.return_value = [
            {"cve_id": "CVE-2021-44228", "epss_score": 0.974, "epss_percentile": 0.995}
        ]
        kev_mock = MagicMock()
        kev_mock.fetch_catalog.return_value = [
            {"cve_id": "CVE-2021-44228", "is_kev": True, "kev_date_added": None, "kev_due_date": None}
        ]
        publisher_mock = MagicMock()

        orch = SyncOrchestrator(
            nvd=nvd_mock,
            ghsa=MagicMock(fetch_delta=MagicMock(return_value=[])),
            osv=osv_mock,
            epss=epss_mock,
            kev=kev_mock,
            publisher=publisher_mock,
        )
        # Run twice to verify idempotency (no duplicate CVEs or ranges)
        orch.run()
        orch.run()

        self.assertEqual(Vulnerability.objects.count(), 1)
        self.assertEqual(VulnerabilityRange.objects.count(), 1)

        vuln = Vulnerability.objects.get(cve_id="CVE-2021-44228")
        self.assertEqual(vuln.description, "NVD description for Log4j")
        self.assertEqual(vuln.cvss_score, 10.0)
        self.assertEqual(vuln.epss_score, 0.974)
        self.assertTrue(vuln.is_kev)
        self.assertFalse(publisher_mock.publish_cve_ingested.called)
        self.assertFalse(publisher_mock.publish_threat_updated.called)
        self.assertTrue(OutboxEvent.objects.filter(event_type="vuln.cve.ingested").exists())
        self.assertTrue(OutboxEvent.objects.filter(event_type="vuln.threat.updated").exists())

    def test_vulnerability_list_updated_since_and_detail(self):
        Vulnerability.objects.create(cve_id="CVE-2024-0001", cvss_score=7.5, is_kev=False)
        future_ts = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()

        resp_all = self.client.get("/api/v1/vulnerabilities")
        self.assertEqual(resp_all.status_code, 200)
        self.assertEqual(resp_all.data["count"], 1)

        resp_delta = self.client.get("/api/v1/vulnerabilities", {"updated_since": future_ts})
        self.assertEqual(resp_delta.status_code, 200)
        self.assertEqual(resp_delta.data["count"], 0)

        resp_detail = self.client.get("/api/v1/vulnerabilities/CVE-2024-0001")
        self.assertEqual(resp_detail.status_code, 200)
        self.assertEqual(resp_detail.data["cve_id"], "CVE-2024-0001")

    @patch("catalog.views.SyncOrchestrator.run", return_value={"ghsa": 1})
    def test_sync_trigger_endpoint(self, mock_run):
        resp = self.client.post("/api/v1/admin/sync/trigger", {"sources": ["ghsa"]}, format="json")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.data["status"], "completed")
        self.assertEqual(resp.data["processed"], {"ghsa": 1})
        mock_run.assert_called_once_with(sources=["ghsa"], days_back=1)

    @patch("catalog.connectors.ghsa.request_with_retry")
    def test_ghsa_raises_on_graphql_errors(self, mock_req):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"errors": [{"message": "Bad credentials"}]}
        mock_req.return_value = mock_resp

        connector = GhsaConnector(token="ghp_fake_real_format")
        with self.assertRaises(RuntimeError):
            connector.fetch_delta(datetime.now(timezone.utc) - timedelta(days=1))

    @patch("catalog.connectors.nvd.request_with_retry")
    def test_nvd_chunks_windows_over_120_days(self, mock_req):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"vulnerabilities": [], "totalResults": 0}
        mock_req.return_value = mock_resp

        connector = NvdConnector(api_key="")
        end = datetime(2026, 11, 30, tzinfo=timezone.utc)
        start = end - timedelta(days=250)
        connector.fetch_delta(start, end)
        # 250 days -> 3 chunks (120 + 120 + 10)
        self.assertEqual(mock_req.call_count, 3)

class OsvNormalizeTests(SimpleTestCase):
    def test_git_ranges_are_skipped(self):
        data = {
            "affected": [
                {
                    "ranges": [
                        {
                            "type": "GIT",
                            "repo": "https://github.com/apache/logging-log4j2",
                            "events": [{"introduced": "8d9204a4"}, {"fixed": "c30a1398"}],
                        }
                    ]
                }
            ]
        }

        result = OsvConnector._normalize("CVE-TEST-0001", data)

        self.assertEqual(result["ranges"], [])


    def test_each_introduced_fixed_pair_becomes_its_own_range(self):
        data = {"affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.15.0"},
                 {"introduced": "2.16.0"}, {"fixed": "2.17.0"}]}]}]}
        result = OsvConnector._normalize("CVE-TEST-0002", data)
        pairs = [(r["introduced"], r["fixed"]) for r in result["ranges"]]
        self.assertEqual(pairs, [("2.0-beta9", "2.15.0"), ("2.16.0", "2.17.0")])


class PublishedAtTests(TestCase):
    def test_nvd_overwrites_wrong_published_at(self):
        orch = SyncOrchestrator(nvd=MagicMock(), ghsa=MagicMock(), osv=MagicMock(),
                                epss=MagicMock(), kev=MagicMock(), publisher=MagicMock())
        wrong = datetime(2026, 11, 26, tzinfo=timezone.utc)
        right = datetime(2021, 12, 10, tzinfo=timezone.utc)

        orch._upsert_vulnerability({"cve_id": "CVE-2021-44228", "published_at": wrong}, source="ghsa")
        orch._upsert_vulnerability({"cve_id": "CVE-2021-44228", "published_at": right}, source="nvd")

        vuln = Vulnerability.objects.get(cve_id="CVE-2021-44228")
        self.assertEqual(vuln.published_at, right)
class UpsertChangeTests(TestCase):
    def test_same_data_twice_does_not_bump_updated_at(self):
        orch = SyncOrchestrator(nvd=MagicMock(), ghsa=MagicMock(), osv=MagicMock(),
                                epss=MagicMock(), kev=MagicMock(), publisher=MagicMock())
        rec = {"cve_id": "CVE-2021-44228", "description": "Log4j RCE", "cvss_score": 10.0}

        orch._upsert_vulnerability(rec, source="nvd")
        first = Vulnerability.objects.get(cve_id="CVE-2021-44228").updated_at

        orch._upsert_vulnerability(rec, source="nvd")
        second = Vulnerability.objects.get(cve_id="CVE-2021-44228").updated_at

        self.assertEqual(first, second)
class NvdOverlapTests(TestCase):
    def test_nvd_window_starts_5_minutes_before_last_sync(self):
        last = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        IngestionCheckpoint.objects.create(source="nvd", last_synced_at=last)
        nvd = MagicMock()
        nvd.fetch_delta.return_value = []
        orch = SyncOrchestrator(nvd=nvd, ghsa=MagicMock(), osv=MagicMock(),
                                epss=MagicMock(), kev=MagicMock(), publisher=MagicMock())

        orch._sync_nvd(days_back=7)

        start_dt = nvd.fetch_delta.call_args[0][0]
        self.assertEqual(start_dt, last - timedelta(minutes=5))
class OutboxModelTests(TestCase):
    def test_new_outbox_event_starts_unsent_with_zero_attempts(self):
        from catalog.models import OutboxEvent

        ev = OutboxEvent.objects.create(
            event_type="vuln.cve.ingested", cve_id="CVE-2021-44228", payload={"source": "nvd"}
        )

        self.assertIsNotNone(ev.event_id)
        self.assertIsNone(ev.sent_at)
        self.assertEqual(ev.attempts, 0)
        self.assertEqual(OutboxEvent.objects.filter(sent_at__isnull=True).count(), 1)
class OutboxWriteTests(TestCase):
    def setUp(self):
        self.orch = SyncOrchestrator(nvd=MagicMock(), ghsa=MagicMock(), osv=MagicMock(),
                                     epss=MagicMock(), kev=MagicMock(), publisher=MagicMock())
        self.rec = {"cve_id": "CVE-2021-44228", "description": "Log4j RCE", "cvss_score": 10.0}

    def test_new_cve_writes_one_outbox_event(self):
        self.orch._upsert_vulnerability(self.rec, source="nvd")

        events = list(OutboxEvent.objects.all())
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "vuln.cve.ingested")
        self.assertEqual(events[0].cve_id, "CVE-2021-44228")
        self.assertEqual(events[0].payload["source"], "nvd")

    def test_same_data_twice_writes_no_second_event(self):
        self.orch._upsert_vulnerability(self.rec, source="nvd")
        self.orch._upsert_vulnerability(self.rec, source="nvd")

        self.assertEqual(OutboxEvent.objects.count(), 1)

    def test_outbox_failure_rolls_back_the_cve(self):
        with patch.object(OutboxEvent.objects, "create", side_effect=RuntimeError("db error")):
            with self.assertRaises(RuntimeError):
                self.orch._upsert_vulnerability(self.rec, source="nvd")

        self.assertFalse(Vulnerability.objects.filter(cve_id="CVE-2021-44228").exists())

        
class OutboxThreatTests(TestCase):
    def setUp(self):
        self.orch = SyncOrchestrator(nvd=MagicMock(), ghsa=MagicMock(), osv=MagicMock(),
                                     epss=MagicMock(), kev=MagicMock(), publisher=MagicMock())

    def test_epss_change_writes_threat_event(self):
        self.orch._upsert_threat({"cve_id": "CVE-2021-44228", "epss_score": 0.97, "epss_percentile": 0.99})

        events = list(OutboxEvent.objects.all())
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "vuln.threat.updated")
        self.assertEqual(events[0].payload["epss_score"], 0.97)
        self.assertFalse(events[0].payload["is_kev"])

    def test_same_epss_twice_writes_no_second_event(self):
        rec = {"cve_id": "CVE-2021-44228", "epss_score": 0.97, "epss_percentile": 0.99}
        self.orch._upsert_threat(rec)
        self.orch._upsert_threat(rec)

        self.assertEqual(OutboxEvent.objects.count(), 1)   

class RelayTests(TestCase):
    def test_pending_event_is_published_and_marked_sent(self):
        from catalog.relay import send_pending

        ev = OutboxEvent.objects.create(
            event_type="vuln.cve.ingested", cve_id="CVE-2021-44228", payload={"source": "nvd"}
        )
        sent = []

        count = send_pending(publish=sent.append)

        self.assertEqual(count, 1)
        self.assertEqual([e.event_id for e in sent], [ev.event_id])
        ev.refresh_from_db()
        self.assertIsNotNone(ev.sent_at)
        
class RelayFailureTests(TestCase):
    def setUp(self):
        from catalog.relay import send_pending
        self.send_pending = send_pending
        self.sent = []

    def publish(self, event):
        if event.cve_id == "CVE-BAD":
            raise RuntimeError("payload too large")
        self.sent.append(event)

    def make(self, cve_id, attempts=0):
        return OutboxEvent.objects.create(
            event_type="vuln.cve.ingested", cve_id=cve_id, payload={}, attempts=attempts
        )

    def test_failed_publish_counts_attempt_and_keeps_event_pending(self):
        bad = self.make("CVE-BAD")

        count = self.send_pending(publish=self.publish)

        bad.refresh_from_db()
        self.assertEqual(count, 0)
        self.assertEqual(bad.attempts, 1)
        self.assertIn("payload too large", bad.last_error)
        self.assertIsNone(bad.sent_at)
        self.assertIsNone(bad.failed_at)

    def test_bad_event_does_not_block_the_others(self):
        self.make("CVE-BAD")
        self.make("CVE-GOOD")

        count = self.send_pending(publish=self.publish)

        self.assertEqual(count, 1)
        self.assertEqual([e.cve_id for e in self.sent], ["CVE-GOOD"])

    def test_fifth_failure_marks_event_dead(self):
        bad = self.make("CVE-BAD", attempts=4)

        self.send_pending(publish=self.publish)
        bad.refresh_from_db()
        self.assertEqual(bad.attempts, 5)
        self.assertIsNotNone(bad.failed_at)

        self.send_pending(publish=self.publish)
        bad.refresh_from_db()
        self.assertEqual(bad.attempts, 5)

class NatsPlugTests(SimpleTestCase):
    def make_event(self):
        return OutboxEvent(event_type="vuln.cve.ingested", cve_id="CVE-2021-44228", payload={"source": "nvd"})

    def test_subject_is_event_type_and_msg_id_is_event_id(self):
        from catalog.publishers import NatsOutboxPublisher
        js = AsyncMock()
        plug = NatsOutboxPublisher(js=js)
        event = self.make_event()
        plug(event)
        args, kwargs = js.publish.call_args
        self.assertEqual(args[0], "vuln.cve.ingested")
        self.assertEqual(kwargs["headers"]["Nats-Msg-Id"], str(event.event_id))
        body = json.loads(args[1])
        self.assertEqual(body["cve_id"], "CVE-2021-44228")

    def test_nats_down_becomes_broker_unavailable(self):
        from catalog.publishers import NatsOutboxPublisher
        from catalog.relay import BrokerUnavailable
        js = AsyncMock()
        js.publish.side_effect = TimeoutError("nats down")
        plug = NatsOutboxPublisher(js=js)
        with self.assertRaises(BrokerUnavailable):
            plug(self.make_event())

class RunRelayCommandTests(TestCase):
    def test_once_sends_pending_events_and_closes_the_plug(self):
        from django.core.management import call_command
        event = OutboxEvent.objects.create(
            event_type="vuln.cve.ingested", cve_id="CVE-2021-44228", payload={"source": "nvd"}
        )
        with patch("catalog.management.commands.run_relay.NatsOutboxPublisher") as Plug:
            call_command("run_relay", "--once")
        plug = Plug.return_value
        plug.assert_called_once()
        plug.close.assert_called_once()
        event.refresh_from_db()
        self.assertIsNotNone(event.sent_at)

class RelayBrokerDownTests(TestCase):
    def test_broker_down_stops_batch_without_counting_attempts(self):
        from catalog.relay import BrokerUnavailable, send_pending
        OutboxEvent.objects.create(event_type="vuln.cve.ingested", cve_id="CVE-A", payload={})
        OutboxEvent.objects.create(event_type="vuln.cve.ingested", cve_id="CVE-B", payload={})
        tried = []

        def publish(event):
            tried.append(event.cve_id)
            raise BrokerUnavailable("nats down")

        sent = send_pending(publish)
        self.assertEqual(sent, 0)
        self.assertEqual(tried, ["CVE-A"])
        for event in OutboxEvent.objects.all():
            self.assertEqual(event.attempts, 0)
            self.assertIsNone(event.failed_at)

class SchedulerDueTests(SimpleTestCase):
    def test_due_sources(self):
        from catalog.scheduler import due_sources
        now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
        last_run = {
            "nvd": None,                           # never ran
            "kev": now - timedelta(minutes=10),    # ran 10 min ago
            "epss": now - timedelta(minutes=61),   # ran 61 min ago
        }
        intervals = {"nvd": 3600, "kev": 3600, "epss": 3600}
        self.assertEqual(due_sources(last_run, intervals, now), ["nvd", "epss"])
class RunSchedulerCommandTests(TestCase):
    def test_once_runs_every_source_one_time_in_order(self):
        from django.core.management import call_command
        with patch("catalog.management.commands.run_scheduler.SyncOrchestrator") as Orch:
            Orch.return_value.run.return_value = {}
            call_command("run_scheduler", "--once")
        calls = [c.kwargs["sources"] for c in Orch.return_value.run.call_args_list]
        self.assertEqual(calls, [["nvd"], ["ghsa"], ["osv"], ["epss"], ["kev"]])

    def test_one_failing_source_does_not_stop_the_others(self):
        from django.core.management import call_command
        with patch("catalog.management.commands.run_scheduler.SyncOrchestrator") as Orch:
            Orch.return_value.run.side_effect = [RuntimeError("nvd down"), {}, {}, {}, {}]
            call_command("run_scheduler", "--once")
        self.assertEqual(Orch.return_value.run.call_count, 5)

class EnsureStreamTests(SimpleTestCase):
    def test_missing_stream_is_created_with_one_hour_window(self):
        import asyncio
        from nats.js.errors import NotFoundError
        from catalog.streams import ensure_stream
        js = AsyncMock()
        js.stream_info.side_effect = NotFoundError()
        result = asyncio.run(ensure_stream(js))
        self.assertEqual(result, "created")
        config = js.add_stream.call_args.args[0]
        self.assertEqual(config.name, "VULN_INGESTION")
        self.assertEqual(config.subjects, ["vuln.>"])
        self.assertEqual(config.duplicate_window, 3600)
        js.update_stream.assert_not_called()

    def test_existing_stream_is_updated_not_created(self):
        import asyncio
        from catalog.streams import ensure_stream
        js = AsyncMock()
        result = asyncio.run(ensure_stream(js))
        self.assertEqual(result, "updated")
        self.assertEqual(js.update_stream.call_args.args[0].duplicate_window, 3600)
        js.add_stream.assert_not_called()

class SetupStreamCommandTests(SimpleTestCase):
    def test_prints_result_and_closes_connection(self):
        from io import StringIO
        from django.core.management import call_command
        nc = MagicMock()
        nc.drain = AsyncMock()
        out = StringIO()
        with patch("nats.connect", AsyncMock(return_value=nc)), patch(
            "catalog.management.commands.setup_stream.ensure_stream",
            AsyncMock(return_value="created"),
        ) as ensure:
            call_command("setup_stream", stdout=out)
        ensure.assert_awaited_once_with(nc.jetstream.return_value)
        nc.drain.assert_awaited_once()
        self.assertIn("VULN_INGESTION created", out.getvalue())