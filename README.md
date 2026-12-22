# VulnA — Ingestion Service (`services/ingestion`)

Welcome! This guide walks you step-by-step through setting up and running the **Ingestion Service** on Windows, even if you are new to Django or Redis.

---

## 1. Prerequisites

Make sure you have:
* **Python 3.10+** (check with `python --version`)
* **Redis** (instructions below)
* *(Optional)* A **GitHub Personal Access Token** (`GITHUB_TOKEN`) for live GHSA data, and an **NVD API Key** (`NVD_API_KEY`) for faster NVD syncs.

---

## 2. How to Install Redis on Windows

Redis does not have an official native Windows installer, so pick **one** of these easy options:

### Option A: Memurai (Recommended — Native Windows Redis)
1. Open **PowerShell or Command Prompt as Administrator** (Right-click Start → **Terminal (Admin)**).
   > **Important:** If you don't run as Administrator, `winget` will fail with `exit code: 1603`.
2. Run:
   ```powershell
   winget install Memurai.MemuraiDeveloper
   ```
3. Memurai starts automatically as a Windows Service on `localhost:6379`.

### Option B: Chocolatey (`redis-64`)
In an **Administrator** PowerShell:
```powershell
choco install redis-64 -y
redis-server
```

### Option C: Portable Redis (No Admin Rights Needed)
1. Download `Redis-x64-3.0.504.zip` from `https://github.com/microsoftarchive/redis/releases`.
2. Unzip it to a folder (e.g. `C:\redis`).
3. Double-click `redis-server.exe` (leave that window open while developing).

### Option D: Docker (If you have Docker Desktop)
```powershell
docker run -d --name vulna-redis -p 6379:6379 redis:7
```

### Verify Redis is Running
Open a terminal and run:
```powershell
redis-cli ping
```
You should see: `PONG`

*(Note: Even if Redis is temporarily stopped, the Django API will still run and save data to SQLite — it will simply log a warning instead of publishing to `VULN_INGESTION`.)*

---

## 3. Project Setup (Python & Dependencies)

Open PowerShell in `f:\fidi\services\ingestion`:

```powershell
cd f:\fidi\services\ingestion

# 1. Create a virtual environment (only needed once)
python -m venv .venv

# 2. Activate the virtual environment
.\.venv\Scripts\Activate.ps1

# 3. Install all required Python packages
pip install -r requirements.txt
```

What gets installed (`requirements.txt`):
* `django` — Web framework & ORM
* `djangorestframework` — REST API endpoints & pagination
* `requests` — HTTP client for external vulnerability APIs
* `redis` — Redis Streams client (`XADD` to `VULN_INGESTION`)
* `python-dotenv` — Loads environment variables from `.env`

---

## 4. Environment Configuration (`.env`)

Copy `.env.example` to `.env` (if `.env` doesn't already exist):
```powershell
Copy-Item .env.example .env
```

Key settings in `.env`:
```env
DJANGO_SECRET_KEY=dev-insecure-secret-key-change-me
DJANGO_DEBUG=true
DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1

DB_ENGINE=sqlite

GITHUB_TOKEN=ghp_your_token_here   # Set to "dummy" to use built-in mock GHSA data
NVD_API_KEY=                       # Optional: increases NVD rate limit from 5 to 50 req/30s

REDIS_URL=redis://localhost:6379/0
VULN_INGESTION_STREAM=VULN_INGESTION
```

> **Security note:** Never commit `.env` to Git. It is already listed in `.gitignore`.

---

## 5. Initialize the Database & Run Tests

```powershell
# Apply database migrations (creates db.sqlite3 locally)
python manage.py migrate

# Run the automated test suite
python manage.py test catalog
```
You should see all tests pass (`OK`).

---

## 6. Run the Service

Start the API server on port `8001`:
```powershell
python manage.py runserver 8001
```

Leave this terminal running, and open a **second PowerShell window** to test the endpoints.

---

## 7. Using the API (PowerShell Examples)

> **PowerShell Tip:** In Windows PowerShell 5.1, `curl` is an alias for `Invoke-WebRequest`, which behaves differently from Linux `curl`. Use **`Invoke-RestMethod`** or **`curl.exe`**.

### Check service health (DB + Redis)
```powershell
Invoke-RestMethod "http://127.0.0.1:8001/api/v1/health"
```

### Trigger a vulnerability sync
Sync GHSA + OSV + EPSS:
```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8001/api/v1/admin/sync/trigger" -ContentType "application/json" -Body '{"sources": ["ghsa", "osv", "epss"], "days_back": 1}'
```

Sync all 5 sources (NVD, GHSA, OSV, EPSS, KEV):
```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8001/api/v1/admin/sync/trigger" -ContentType "application/json" -Body '{"days_back": 1}'
```

Or run a sync from the CLI (useful for scheduled cron jobs / Windows Task Scheduler):
```powershell
python manage.py run_sync --sources ghsa osv epss
```

### Check sync checkpoints & health
```powershell
Invoke-RestMethod "http://127.0.0.1:8001/api/v1/admin/sync/status"
```

### Query vulnerabilities (paginated & delta filter)
```powershell
# All vulnerabilities (paginated)
Invoke-RestMethod "http://127.0.0.1:8001/api/v1/vulnerabilities"

# Only vulnerabilities updated since a timestamp
Invoke-RestMethod "http://127.0.0.1:8001/api/v1/vulnerabilities?updated_since=2026-11-01T00:00:00Z"

# Single CVE details + affected SemVer ranges
Invoke-RestMethod "http://127.0.0.1:8001/api/v1/vulnerabilities/CVE-2021-44228"
```

### Inspect events published to Redis Streams
```powershell
redis-cli XRANGE VULN_INGESTION - +
```

---

## 8. Switching to PostgreSQL in Production

Locally this project uses SQLite (`db.sqlite3`). To switch to PostgreSQL (`ingestion` schema):
1. Install `psycopg[binary]` (`pip install "psycopg[binary]>=3.2"`).
2. Set `DB_ENGINE=postgres` and fill in `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_SCHEMA=ingestion` in `.env`.
3. Run `python manage.py migrate`.

---

## 9. Troubleshooting

* **`Installer failed with exit code: 1603` when installing Memurai:** Run PowerShell/CMD **as Administrator**.
* **`Invoke-WebRequest : Cannot bind parameter 'Headers'`:** You typed `curl` in PowerShell. Use `curl.exe` or `Invoke-RestMethod` instead.
* **`Redis unavailable; skipped publishing...`:** Redis/Memurai is not running on `localhost:6379`. Start Redis and re-run the sync.
* **`GitHub GraphQL error: Bad credentials`:** Check `GITHUB_TOKEN` in `.env` (or set `GITHUB_TOKEN=dummy` to use mock GHSA data).
# vulna-ingestion
