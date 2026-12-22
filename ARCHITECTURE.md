# Architecture & Handover Guide — Ingestion Service (`services/ingestion`)

This document explains **what** the Ingestion Service does, **how** it works internally, and **why** specific technologies (like Redis Streams, checkpoints, and rate limiters) were chosen.

---

## 1. What This Project Does

This service is part of **VulnA (Vulnerability Analytics)**, a microservices platform that helps engineering and security teams track software vulnerabilities.

The **Ingestion Service** is the **single source of truth for vulnerability intelligence**. Its job is to:
1. Continuously pull new and updated vulnerability data from **5 external public sources**.
2. **Normalize** their different JSON/GraphQL formats into one unified structure.
3. **Merge** them by `CVE ID` (e.g. `CVE-2021-44228`) into a local database without creating duplicates.
4. **Expose REST APIs** so other services (like the **Matcher Service**) can query vulnerabilities.
5. **Publish real-time events** to a message stream (`VULN_INGESTION`) whenever new CVEs or threat updates arrive.

---

## 2. The 5 External Data Sources & How Merging Works

No single public API contains all the data VulnA needs:

| Source | Endpoint | What It Provides |
| :--- | :--- | :--- |
| **NVD** | `https://services.nvd.nist.gov/rest/json/cves/2.0` | Official CVE descriptions, CVSS severity/scores, CWE weakness IDs |
| **GHSA** | `https://api.github.com/graphql` | GitHub Security Advisories, affected package ecosystems & version ranges |
| **OSV** | `https://api.osv.dev/v1/vulns/{cveId}` | Exact SemVer ranges (`introduced`, `fixed`, `last_affected`) and `purl` |
| **FIRST EPSS** | `https://api.first.org/data/v1/epss` | 30-day exploitation probability (`epss_score`, `epss_percentile`) |
| **CISA KEV** | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Confirmed active exploitation in the wild (`is_kev = true/false`) |

### Entity Resolution (Merging by `cve_id`)
Each source formats its data differently. Our connectors normalize every response into a common dictionary keyed by `cve_id`. Then `SyncOrchestrator` (`catalog/services.py`) performs an **idempotent upsert**:
* If `CVE-2021-44228` doesn't exist yet, it creates one row in `vulnerabilities`.
* If it already exists, it updates only the relevant fields (e.g., NVD updates CVSS/description, OSV adds SemVer rows in `vulnerability_ranges`, EPSS updates probability scores, KEV sets `is_kev=True`).
* Running the same sync twice will **never** create duplicate CVEs or duplicate ranges (enforced by primary key `cve_id` and a `UniqueConstraint` on `vulnerability_ranges`).

---

## 3. Why We Implemented Redis (Redis Streams)

In a microservices architecture, the Ingestion Service should **not** directly write to the **Matcher**, **Notification**, or **Analytics** databases, and those services shouldn't constantly poll Ingestion's REST API every few seconds.

Instead, we use **Redis Streams** (`VULN_INGESTION` stream) as an asynchronous event bus:

* **`vuln.cve.ingested`** — Published whenever a CVE or its SemVer ranges are created/updated.
  * **Matcher Service** listens to this to re-check if any user SBOMs are affected.
  * **Analytics Service** listens to this to append records into ClickHouse.
* **`vuln.threat.updated`** — Published whenever a CVE's `epss_score`, `epss_percentile`, or `is_kev` flag changes.
  * **Matcher Service** recalculates finding priority tiers (Tier 1 KEV, Tier 2 EPSS).
  * **Notification Service** raises in-app alerts for critical/actively exploited threats.

### Why Redis Streams specifically?
* **Lightweight & fast:** Much simpler to run locally than Kafka while still providing persistent, ordered, consumer-group message streams (`XADD` / `XREADGROUP`).
* **Decoupling:** If the Matcher or Analytics service is temporarily offline, messages stay safely in the `VULN_INGESTION` stream until those services come back online.
* **Graceful degradation:** In `catalog/events.py`, if Redis is down during local development, the service logs a warning and continues saving to the database instead of crashing.

---

## 4. Rate Limiting & Checkpoints

* **Rate Limiting (`catalog/rate_limiter.py`):**
  External APIs (especially NVD: 5 requests per 30 seconds without an API key) will block you (`HTTP 429`) if you send requests too fast. `SlidingWindowRateLimiter` pauses requests automatically so we stay within limits, and `request_with_retry` retries transient `429`/`5xx` errors with exponential backoff.
* **NVD 120-Day Window Chunking (`catalog/connectors/nvd.py`):**
  NVD rejects `lastModStartDate` / `lastModEndDate` queries spanning more than 120 days. The connector automatically splits larger ranges into <=120-day chunks.
* **Checkpoints (`ingestion_checkpoints` table):**
  Every source records its `last_synced_at`, `status` (`IDLE`, `RUNNING`, `SUCCESS`, `FAILED`), `records_processed`, and `last_error`. On the next run, NVD and GHSA only fetch CVEs modified *since* `last_synced_at` (delta ingestion), rather than re-downloading the entire internet.

---

## 5. Database Tables (Exclusive Ownership)

Only the Ingestion Service reads/writes these 3 tables (SQLite locally, PostgreSQL `ingestion` schema in production):
1. `vulnerabilities` — One row per `cve_id` (description, CVSS, CWEs, EPSS, KEV, `updated_at`).
2. `vulnerability_ranges` — Many rows per `cve_id` (ecosystem, package name, `purl`, SemVer `introduced`/`fixed`).
3. `ingestion_checkpoints` — One row per source (`nvd`, `ghsa`, `osv`, `epss`, `kev`).

Other services must call `GET /api/v1/vulnerabilities?updated_since=...` or `GET /api/v1/vulnerabilities/{cveId}` instead of querying these tables directly.

---

## 6. Codebase Map

```text
services/ingestion/
├── .env                         # Local secrets & config (git-ignored)
├── .env.example                 # Template for .env
├── .gitignore                   # Ignores .env, .venv, db.sqlite3
├── README.md                    # Beginner setup & run guide
├── ARCHITECTURE.md              # This handover document
├── requirements.txt             # Python dependencies
├── manage.py                    # Django CLI entrypoint
├── specs/001-vulnerability-ingestion/spec.md
├── ingestion_service/
│   ├── settings.py              # SQLite/Postgres config, logging, env vars
│   └── urls.py                  # Mounts /api/v1/
└── catalog/
    ├── models.py                # Vulnerability, VulnerabilityRange, IngestionCheckpoint
    ├── serializers.py           # DRF JSON serializers
    ├── views.py                 # 4 core endpoints + /api/v1/health
    ├── urls.py                  # URL routes
    ├── events.py                # Redis Streams publisher (VULN_INGESTION)
    ├── rate_limiter.py          # Sliding-window rate limiter + HTTP retry
    ├── services.py              # SyncOrchestrator (entity resolution & checkpoints)
    ├── tests.py                 # Automated unit & API tests
    ├── management/commands/
    │   └── run_sync.py          # CLI command: python manage.py run_sync
    └── connectors/
        ├── nvd.py               # NVD REST 2.0 connector
        ├── ghsa.py              # GitHub GraphQL connector (+ dummy fallback)
        ├── osv.py               # OSV SemVer enrichment connector
        ├── epss.py              # FIRST EPSS connector
        └── kev.py               # CISA KEV JSON feed connector
```
