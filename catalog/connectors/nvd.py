"""NVD REST JSON 2.0 delta connector."""

from datetime import datetime, timezone
from typing import Any

import requests
from django.conf import settings
from django.utils.dateparse import parse_datetime

from catalog.rate_limiter import SlidingWindowRateLimiter, request_with_retry

NVD_CVES_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NvdConnector:
    """Fetches newly published and modified CVEs from NVD API 2.0."""

    def __init__(self, api_key: str | None = None, session: requests.Session | None = None):
        self.api_key = api_key if api_key is not None else settings.NVD_API_KEY
        self.session = session or requests.Session()
        # 50 req / 30s with API key, 5 req / 30s without
        max_calls = 45 if self.api_key else 5
        self.rate_limiter = SlidingWindowRateLimiter(max_calls=max_calls, period_seconds=30.0)

    def fetch_delta(self, start_dt: datetime, end_dt: datetime) -> list[dict[str, Any]]:
        """Fetch and normalize CVEs modified between start_dt and end_dt (chunked to <=120 days)."""
        from datetime import timedelta

        headers = {"apiKey": self.api_key} if self.api_key else {}
        records: list[dict[str, Any]] = []
        max_window = timedelta(days=120)
        cursor_start = start_dt.astimezone(timezone.utc)
        final_end = end_dt.astimezone(timezone.utc)

        while cursor_start < final_end:
            cursor_end = min(cursor_start + max_window, final_end)
            start_iso = cursor_start.strftime("%Y-%m-%dT%H:%M:%S.000Z")
            end_iso = cursor_end.strftime("%Y-%m-%dT%H:%M:%S.000Z")

            start_index = 0
            results_per_page = 200

            while True:
                params = {
                    "lastModStartDate": start_iso,
                    "lastModEndDate": end_iso,
                    "startIndex": start_index,
                    "resultsPerPage": results_per_page,
                }
                resp = request_with_retry(
                    self.session,
                    "GET",
                    NVD_CVES_URL,
                    rate_limiter=self.rate_limiter,
                    headers=headers,
                    params=params,
                )
                data = resp.json()
                vulns = data.get("vulnerabilities", [])
                for item in vulns:
                    normalized = self._normalize(item.get("cve", {}))
                    if normalized:
                        records.append(normalized)

                total_results = data.get("totalResults", 0)
                start_index += len(vulns)
                if not vulns or start_index >= total_results:
                    break

            cursor_start = cursor_end

        return records

    @staticmethod
    def _normalize(cve: dict[str, Any]) -> dict[str, Any] | None:
        cve_id = cve.get("id")
        if not cve_id:
            return None

        descriptions = cve.get("descriptions", [])
        en_desc = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")

        cvss_score, cvss_vector, cvss_severity = _extract_cvss(cve.get("metrics", {}))
        cwe_ids = _extract_cwes(cve.get("weaknesses", []))

        return {
            "cve_id": cve_id,
            "description": en_desc,
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "cvss_severity": cvss_severity,
            "cwe_ids": cwe_ids,
            "published_at": parse_datetime(cve.get("published", "")),
            "source_updated_at": parse_datetime(cve.get("lastModified", "")),
        }


def _extract_cvss(metrics: dict[str, Any]) -> tuple[float | None, str, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            cvss_data = entries[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            vector = cvss_data.get("vectorString", "")
            severity = entries[0].get("baseSeverity") or cvss_data.get("baseSeverity", "")
            return score, vector, severity
    return None, "", ""


def _extract_cwes(weaknesses: list[dict[str, Any]]) -> list[str]:
    cwes: list[str] = []
    for w in weaknesses:
        for desc in w.get("description", []):
            val = desc.get("value", "")
            if val.startswith("CWE-") and val not in cwes:
                cwes.append(val)
    return cwes
