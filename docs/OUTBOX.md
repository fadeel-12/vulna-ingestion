# Ingestion Outbox

How the ingestion service sends events to NATS without losing them.

## Problem: dual write

A sync must do two things: save the CVE in the database **and** tell other
services (event on NATS). There is no transaction that covers both. Without a
pattern, a crash between the two writes either loses the event (DB saved, NATS
not) or creates a ghost event (NATS sent, DB rolled back).

## Solution: transactional outbox + relay

1. **Write side** (`catalog/services.py`, `_upsert_vulnerability` / `_upsert_threat`):
   the data change and a row in `ingestion_outbox` are saved in **one**
   `@transaction.atomic` block. Either both exist or neither does.
2. **Relay** (`catalog/relay.py`, started by `python manage.py run_relay`):
   every 2 s it reads up to 100 pending rows (oldest first), publishes each to
   NATS JetStream, and sets `sent_at` after the PubAck.
3. **NATS JetStream** (stream `VULN_INGESTION`, subjects `vuln.>`) stores the
   event; consumers (Vulnerability Finder, others) read it.

## Table `ingestion_outbox` (`OutboxEvent` in `catalog/models.py`)

| Column       | Meaning                                                  |
|--------------|----------------------------------------------------------|
| `event_id`   | UUID, primary key. Also sent as `Nats-Msg-Id` (dedupe).  |
| `event_type` | NATS subject, e.g. `vuln.cve.ingested`.                  |
| `cve_id`     | CVE the event is about.                                  |
| `payload`    | JSON body (see below).                                   |
| `created_at` | When the data change happened.                           |
| `sent_at`    | Set after PubAck. `NULL` = pending.                      |
| `attempts`   | Failed publish attempts.                                 |
| `last_error` | Last error text (max 1000 chars).                        |
| `failed_at`  | Set after 5 failed attempts = dead event.                |

Row states: **pending** (`sent_at` and `failed_at` NULL) → **sent**, or → **dead**.

## Events

| Subject               | Written when                        | Payload                                               |
|-----------------------|-------------------------------------|-------------------------------------------------------|
| `vuln.cve.ingested`   | A CVE is created or its data changed | `cve_id`, `source`, `ranges_count`                    |
| `vuln.threat.updated` | EPSS score or KEV flag changed       | `cve_id`, `epss_score`, `epss_percentile`, `is_kev`   |

Message on the wire (`catalog/publishers.py`):

```json
{
  "event_id": "981b3413-9530-4e43-ae7b-3bcbbcd11cb6",
  "event_type": "vuln.threat.updated",
  "cve_id": "CVE-2026-84982",
  "created_at": "2026-12-13T11:09:37Z",
  "payload": {"cve_id": "CVE-2026-84982", "epss_score": 0.00938, "epss_percentile": 0.6254, "is_kev": false}
}
```

Header: `Nats-Msg-Id: <event_id>`.

## Delivery guarantees

- **At-least-once.** If the relay crashes after PubAck but before `sent_at` is
  saved, the event is sent again on the next run.
- **Dedupe.** JetStream drops a second message with the same `Nats-Msg-Id`
  inside the duplicate window (1 hour, `catalog/streams.py`). Consumers should
  still be idempotent (key: `event_id`).
- **Order.** Oldest first per batch. No strict global order across retries.

## Failure handling

| Failure                          | What the relay does                                                  |
|----------------------------------|----------------------------------------------------------------------|
| NATS down (`BrokerUnavailable`)  | Stops the batch, counts no attempt, tries again next tick.           |
| Event-specific error             | `attempts += 1`, saves `last_error`, continues with next event.      |
| 5 failed attempts                | Sets `failed_at` → dead, never retried automatically.                |

Health check (`/api/v1/health`) shows pending and dead counts.

## Diagram

```mermaid
sequenceDiagram
    participant S as Scheduler / SyncOrchestrator
    participant DB as Database
    participant R as Relay (run_relay)
    participant N as NATS JetStream
    participant F as Vulnerability Finder

    S->>DB: BEGIN
    S->>DB: upsert vulnerability / ranges
    S->>DB: insert ingestion_outbox row (sent_at = NULL)
    S->>DB: COMMIT (both or nothing)

    loop every 2 s
        R->>DB: SELECT pending (oldest first, max 100)
        R->>N: publish(subject, body, Nats-Msg-Id = event_id)
        alt PubAck
            N-->>R: ack (stream seq)
            R->>DB: set sent_at = now
        else NATS down
            R->>R: stop batch, retry next tick
        else event error
            R->>DB: attempts += 1 (dead after 5)
        end
    end

    N-->>F: deliver event
    F->>F: dedupe by event_id, then read full record via REST API
```

## Commands

```bash
python manage.py run_relay            # loop, every 2 s
python manage.py run_relay --once     # one batch, then exit
```

## Open items (see FIXES.md)

- Delete sent rows older than 7 days.
- Jitter on retries.
- Decide who creates the stream (`setup_stream` vs. infra).
