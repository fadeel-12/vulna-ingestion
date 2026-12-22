"""CISA Known Exploited Vulnerabilities (KEV) JSON feed connector."""

from typing import Any

import requests
from django.utils.dateparse import parse_date

from catalog.rate_limiter import request_with_retry

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class KevConnector:
    """Downloads and normalizes the CISA KEV catalog."""

    def __init__(self, session: requests.Session | None = None):
        self.session = session or requests.Session()

    def fetch_catalog(self) -> list[dict[str, Any]]:
        """Fetch all KEV entries from CISA's JSON feed."""
        resp = request_with_retry(self.session, "GET", CISA_KEV_URL)
        data = resp.json()
        records: list[dict[str, Any]] = []
        for item in data.get("vulnerabilities", []):
            cve_id = item.get("cveID")
            if not cve_id:
                continue
            records.append(
                {
                    "cve_id": cve_id,
                    "description": item.get("shortDescription", ""),
                    "is_kev": True,
                    "kev_date_added": parse_date(item.get("dateAdded", "")),
                    "kev_due_date": parse_date(item.get("dueDate", "")),
                }
            )
        return records
