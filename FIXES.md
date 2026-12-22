# Fixes Log: Ingestion Service (WP1)

All fixes follow TDD: the test is written first and fails (Red), then the fix makes it pass (Green).

**Status (2026-12-06):** 5 fixes + transactional outbox with NATS JetStream relay + scheduler done,
`python manage.py test catalog` → **29 tests OK** (was 7). Verified end-to-end on a local NATS server.

| # | Fix | File | Test |
|---|-----|------|------|
| 1 | OSV: skip GIT ranges | `catalog/connectors/osv.py` | `OsvNormalizeTests.test_git_ranges_are_skipped` |
| 2 | OSV: keep every introduced/fixed pair | `catalog/connectors/osv.py` | `OsvNormalizeTests.test_each_introduced_fixed_pair_becomes_its_own_range` |
| 3 | NVD corrects a wrong `published_at` | `catalog/services.py` | `PublishedAtTests.test_nvd_overwrites_wrong_published_at` |
| 4 | Save only when something changed | `catalog/services.py` | `UpsertChangeTests.test_same_data_twice_does_not_bump_updated_at` |
| 5 | NVD window overlaps by 5 minutes | `catalog/services.py` | `NvdOverlapTests.test_nvd_window_starts_5_minutes_before_last_sync` |

---

## Fix 1: OSV skips GIT ranges

**Problem:** OSV records for CVE IDs often contain only `GIT` ranges. Their events are commit
hashes (`8d9204a4`), not package versions. The code saved them as version ranges, with no
package name. The matcher cannot compare a commit hash with a version like `2.14.1`.

**Example (Log4Shell, CVE-2021-44228):**
```text
Before: range  introduced = 8d9204a4, fixed = c30a1398, package = ""   ← garbage row
After:  range skipped
```

**Fix:** in `_normalize`, only `SEMVER` and `ECOSYSTEM` ranges are read:
```python
if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
    continue
```

---

## Fix 2: OSV keeps every introduced/fixed pair

**Problem:** one range can hold several vulnerable windows. The old loop kept one variable for
`introduced` and one for `fixed`, so every new event overwrote the previous one. Only the last
window was saved.

**Example (log4j-core):**
```text
OSV events: introduced 2.0-beta9 → fixed 2.15.0 → introduced 2.16.0 → fixed 2.17.0

Before: 1 range   2.16.0 – 2.17.0
After:  2 ranges  2.0-beta9 – 2.15.0  and  2.16.0 – 2.17.0
```
Impact before the fix: a project on log4j 2.10 was reported as **safe**, though it is vulnerable.

**Fix:** track an open `start`. Each `fixed` / `last_affected` closes a pair and saves it.
An `introduced` without an end is saved as an open range (no fix yet).
```python
start = None
for ev in rng.get("events", []):
    if "introduced" in ev:
        start = ev["introduced"]
    elif "fixed" in ev and start is not None:
        add_range(start, ev["fixed"], "")
        start = None
    elif "last_affected" in ev and start is not None:
        add_range(start, "", ev["last_affected"])
        start = None
if start is not None:
    add_range(start, "", "")
```

---

## Fix 3: NVD corrects a wrong `published_at`

**Problem:** `published_at` was written only when empty. If another source (e.g. the dummy
GHSA mode) wrote a wrong date first, the correct NVD date never replaced it.

**Example (seen in the local DB):**
```text
CVE-2021-44228  published_at = 2026-11-26   ← wrong (Log4Shell is from 2021)
```

**Fix:** NVD may overwrite, same rule as `description` and `cvss_score`:
```python
if rec.get("published_at") and (vuln.published_at is None or source == "nvd"):
    vuln.published_at = rec["published_at"]
```
Other sources still only fill an empty date.

**Note:** wrong dates already in the DB are fixed only when NVD sends that CVE again.
A one-time full NVD resync (large `days_back`) cleans them up.

---

## Fix 4: save only when something changed

**Problem:** `_upsert_vulnerability` called `vuln.save()` every time. `updated_at` has
`auto_now=True`, so it moved forward even when NVD resent identical data. Then
`GET /vulnerabilities?updated_since=…` returned CVEs that did not really change, and consumers
redid work for them.

**Example:**
```text
10:00  NVD: CVE-2021-44228, score 10.0  → row created, updated_at = 10:00
12:00  NVD: same data again             → before: updated_at = 12:00 ❌   after: stays 10:00 ✅
```

**Fix:** take a snapshot of the fields before merging, save only if the row is new or a field
differs:
```python
tracked = ("description", "cvss_score", "cvss_vector", "cvss_severity",
           "cwe_ids", "published_at", "source_updated_at")
before = {f: getattr(vuln, f) for f in tracked}
...
if created or any(getattr(vuln, f) != before[f] for f in tracked):
    vuln.save()
```

---

## Fix 5: NVD window overlaps by 5 minutes

**Problem:** the NVD delta window started exactly at the last successful sync. A CVE whose
`lastModified` is just before that time, but which NVD shows in its API a little later
(indexing delay), fell outside every window and was missed forever.

**Example:**
```text
11:59:50  CVE changes on NVD, visible in the API only at 12:00:30
12:00:00  our sync: not visible yet → checkpoint = 12:00:00
14:00:00  next window 12:00 → 14:00: 11:59:50 is outside → missed ❌
With fix: window 11:55 → 14:00 → found ✅
```

**Fix:** a named constant and a start 5 minutes earlier (first run unchanged):
```python
NVD_OVERLAP = timedelta(minutes=5)  # NVD indexing safety margin

if cp.last_synced_at:
    start_dt = cp.last_synced_at - NVD_OVERLAP
else:
    start_dt = now - timedelta(days=days_back)
```
CVEs seen twice are harmless: the upsert is idempotent, and Fix 4 skips the write when
nothing changed. The value can be raised (e.g. 15 min) in one place.

---

## Outbox (done)

**Why:** events were published to Redis *after* the DB transaction. If Redis was down,
`events.py` only logged a warning and the event was lost. Now the event is written to an
`ingestion_outbox` table **in the same transaction** as the data: both are saved, or neither.

**Step 1 done: table** (`catalog/models.py` → `OutboxEvent`, migration `0002_outboxevent`)

| Column | Meaning |
|---|---|
| `event_id` | UUID, primary key; later used as `Nats-Msg-Id` for deduplication |
| `event_type` | `vuln.cve.ingested` or `vuln.threat.updated` |
| `cve_id`, `payload` | which CVE, event data (JSON) |
| `created_at` | send order (oldest first) |
| `sent_at` | NULL = not sent yet |
| `attempts`, `last_error`, `failed_at` | retry count; after 5 failures the row is marked dead |

**Step 2 done: write in the same transaction** (`catalog/services.py`)
- `_upsert_vulnerability`: writes `vuln.cve.ingested` only if a field changed or a new range was added.
- `_upsert_threat`: writes `vuln.threat.updated` only if EPSS or KEV changed. Payload is built from
  the saved row, so it always holds both EPSS and KEV.
- Same data twice → no second event (works together with Fix 4).
- Outbox insert fails → the CVE change is rolled back too.
- Payload shapes are the same as the old Redis events.

Tests: `OutboxModelTests`, `OutboxWriteTests` (incl. rollback), `OutboxThreatTests`.

**Step 3 done: relay** (`catalog/relay.py` → `send_pending(publish)`)
- Reads pending rows (`sent_at` and `failed_at` empty), oldest first, 100 per batch.
- Success → `sent_at` is set.
- Event error → `attempts` +1, `last_error` saved; after 5 attempts `failed_at` is set (dead,
  stays in the table for a human to check). The next events still go out.
- `BrokerUnavailable` (NATS down) → the batch stops, **no** attempt is counted, nothing goes dead.
  Example: NATS down for 1 hour → events stay pending and go out when NATS is back.

**Step 4 done: NATS plug** (`catalog/publishers.py` → `NatsOutboxPublisher`, library `nats-py>=2.9,<3`)
- Subject = `event_type` (`vuln.cve.ingested`, `vuln.threat.updated`), stream `VULN_INGESTION`.
- Header `Nats-Msg-Id` = `event_id` → JetStream drops a duplicate if the relay sends the same
  event twice (sent, then crash before `sent_at` was written). Delivery is at-least-once.
- One connection is reused for all events. NATS/network errors become `BrokerUnavailable`;
  errors are never swallowed (the old Redis publisher logged and dropped them).
- Setting: `NATS_URL` (default `nats://localhost:4222`).

**Step 5 done: command** (`catalog/management/commands/run_relay.py`)
```bash
python manage.py run_relay              # every 2 s, Ctrl+C to stop
python manage.py run_relay --once       # one batch, then exit
python manage.py run_relay --interval 5
```

**Step 6 done: old path removed.** The 5 direct `self.publisher.publish_*` calls in
`services.py` are gone. The only way out for an event is now: DB transaction → outbox → relay → NATS.

Tests: `RelayTests`, `RelayFailureTests`, `NatsPlugTests`, `RunRelayCommandTests`,
`RelayBrokerDownTests`, and `IngestionServiceTests` now checks that the old publisher is not called.

**Run only one relay.** Two relays read the same pending rows and both publish them. Within
1 hour JetStream drops the copy (same `Nats-Msg-Id`), but this is not safe in general.
On Postgres, use `select_for_update(skip_locked=True)` so several relays can run safely.

**Poison event blocks the queue (found 2026-12-16).** `publishers.py` turns *every*
`nats.errors.Error` into `BrokerUnavailable`. That includes `MaxPayloadError` and
`nats.js.errors.APIError` (e.g. stream full, wrong stream), which are problems of one event or
of the stream, not "NATS is down". The relay then stops the batch without counting an attempt,
so the same oldest event is tried forever and every newer event waits behind it
(head-of-line blocking). Fix: only connection errors, `TimeoutError` and `NoRespondersError`
mean `BrokerUnavailable`; other errors count as an attempt (dead after 5). Red test first.

---

## Scheduler (done)

**Why:** every sync was started by hand. The team plan requires every feed to be synced within
60 minutes of an upstream change.

- `catalog/scheduler.py` → `due_sources(last_run, intervals, now)`: a source is due if it never
  ran or its interval has passed. Order follows the settings: nvd → ghsa → osv → epss → kev.
- `catalog/management/commands/run_scheduler.py`:
  ```bash
  python manage.py run_scheduler          # checks every 60 s, runs due sources
  python manage.py run_scheduler --once   # every source one time, then exit (like RUN_ONCE)
  ```
- Intervals: `SYNC_INTERVALS` in settings, default 3600 s, override per source with
  `NVD_INTERVAL_SECONDS`, `GHSA_INTERVAL_SECONDS`, `OSV_INTERVAL_SECONDS`,
  `EPSS_INTERVAL_SECONDS`, `KEV_INTERVAL_SECONDS`.
- On start, the last run time is read from the checkpoint table, so a restart does not run
  everything again.
- After a run (success **or** failure) the next run is one interval later, so a failing API is
  not called every minute.
- One failing source does not stop the others.

Tests: `SchedulerDueTests`, `RunSchedulerCommandTests`.

---

## Verified locally (2026-12-06)

Setup: `docker run -d --name vulna-nats -p 4222:4222 -p 8222:8222 -v vulna-nats-data:/data nats:2.10 -js -sd /data -m 8222`,
stream `VULN_INGESTION` with subjects `vuln.>`. Monitoring: `http://localhost:8222/jsz?streams=true`.

| Check | Result |
|---|---|
| KEV sync → 6 new CVEs → 6 outbox rows → relay → 6 messages in NATS | ✅ |
| NVD (10,169), OSV, EPSS syncs → 10,700 outbox rows, all sent, 0 dead | ✅ |
| Message has subject = `event_type`, header `Nats-Msg-Id` = `event_id` | ✅ |
| Same event re-sent within 2 min → JetStream drops it | ✅ |
| Same event re-sent after 2 min → JetStream stores a duplicate | expected (see below) |
| NATS restarted while relay was running → `BrokerUnavailable`, nothing went dead, rest sent later | ✅ |
| Log4Shell EPSS set to 0.1 by hand → EPSS sync restored 0.99999 → one `vuln.threat.updated` | ✅ |
| Scheduler restart → sources synced < 60 min ago were skipped | ✅ |

Lesson: a NATS container without a volume lost 300 already-sent messages when it was deleted.
`sent_at` means "NATS accepted it"; after that, NATS storage must be durable (volume).

### Note for consumer teams (Matcher, Notification, Analytics)

- Delivery is **at-least-once**. JetStream drops duplicates only inside its duplicate window
  (default 2 minutes). A consumer can still get the same event twice.
- Deduplicate on `event_id`: keep a `processed_events` table with a UNIQUE `event_id`, insert it
  in the same transaction as your own change, skip the event if the insert fails.
- Use a durable consumer name and ack each message after processing.
- Event body: `event_id`, `event_type`, `cve_id`, `created_at`, `payload`.
  `vuln.cve.ingested` payload: `cve_id`, `source`, `ranges_count`.
  `vuln.threat.updated` payload: `cve_id`, `epss_score`, `epss_percentile`, `is_kev`.
  The event says "this CVE changed"; read the full record from `GET /api/v1/vulnerabilities/{cveId}`.

---

## Still open

**Security**
- Revoke the GitHub token that was in `.env`. Rebuild the zip without `.env`, `db.sqlite3`,
  `__pycache__` and `.idea`.

**Team decisions**
- Broker: NATS JetStream (decided). Still open: which events schema is the source of truth?
  Who creates the `VULN_INGESTION` stream (subjects `vuln.>`)?

**Outbox follow-ups**
- Cleanup: remove the unused `publisher` parameter and `catalog/events.py` (old Redis code),
  unused `ranges_count` variables, and the leftover `start_dt = ...` line in `_sync_nvd`.
- ~~Health check (`views.py`) still pings Redis~~ → done: shows pending / dead outbox counts.
- Delete sent outbox rows older than 7 days.
- Decide who creates the stream. ~~Longer `duplicate_window`~~ → done: 1 hour in `streams.py`.
- Docker Compose: NATS (with volume) + Postgres + API + `run_scheduler` + `run_relay`.
- GHSA returned only 1 record since 2026-11-30: check the connector and the token.
- Optional: put `changed_fields` into the payload, and a small dashboard (overview + CVE timeline).

**Small bugs**
- OSV: follow `GHSA-…` aliases to get package ranges
- Delete old GIT range rows from the DB
- Dummy GHSA writes wrong dates
- KEV: CVE removed from the catalog → set `is_kev = FALSE` (guard against an empty list)
- EPSS for all CVEs
- Jitter on retries (`Retry-After` handling is done in `rate_limiter.py`)
- One-time NVD resync to clean old wrong `published_at` values

**Found 2026-12-14 (live DB check: 20,425 CVEs, only ~1 % have package ranges)**

*OSV coverage (highest priority: the Matcher needs ranges)*
- OSV `versions`-only records are skipped: when `ranges` is null and only
  `versions: ["6.3.2.1"]` is given, no row is saved (e.g. `org.xbib.elasticsearch:log4j`).
- OSV lookup by CVE id misses records stored under a GHSA id (CVE only in `aliases`).
  Log4Shell: 0 ranges by CVE id, 10 by GHSA id.
- OSV run alone (scheduler) checks only the 100 most recently updated CVEs (`services.py`
  `[:100]` fallback). Use the OSV `modified_id.csv` delta feed instead.
- OSV checkpoint stays `RUNNING` after an error (seen 2026-12-14).

*OSV vs GHSA merge*
- `UniqueConstraint` on ranges includes `raw_range` and a case-sensitive `ecosystem`, so the
  same range from GHSA (`maven`, `">= 2.13.0, < 2.15.0"`) and OSV (`Maven`, events) is stored
  twice. Normalize ecosystem to lowercase and drop `raw_range` from the constraint.
- Decision (2026-12-15): keep GHSA and make it real (no dummy mode). Needed: a real
  `GITHUB_TOKEN` in `.env`, parse `vulnerableVersionRange` into introduced / fixed /
  last_affected, lowercase ecosystem, build `purl`, page through more than 20 packages,
  and merge with OSV without duplicate rows.

*Error handling*
- `EVENT_ERRORS` in the relay: `MaxPayloadError` and `BadSubjectError` must count as event
  errors (attempt + 1), not `BrokerUnavailable`.
- `_sync_*` returns 0 on failure, so the summary hides how many records were saved.
- `services.py` around line 260: `elif rec.get("description")` is tied to the KEV branch.

*Docs*
- `ARCHITECTURE.md` section 3 still describes Redis; the service uses NATS JetStream.
- Spec Kit (`plan.md`, `research.md`, `tasks.md`) still says FastAPI and a `src/` layout;
  the code uses Django REST Framework. `tasks.md` checkboxes do not show the real progress.

**Later**
- API contract shape, event payload contract, Keycloak auth, scheduler (sync outside the
  request), Postgres
