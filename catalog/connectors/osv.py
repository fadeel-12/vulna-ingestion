"""OSV REST JSON API connector for SemVer range enrichment."""

import logging
from typing import Any

import requests

from catalog.rate_limiter import SlidingWindowRateLimiter, request_with_retry

logger = logging.getLogger(__name__)
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{cve_id}"


class OsvConnector:
    """Enriches CVEs with affected package ecosystems and exact SemVer ranges from OSV."""

    def __init__(self, session: requests.Session | None = None):
        self.session = session or requests.Session()
        self.rate_limiter = SlidingWindowRateLimiter(max_calls=30, period_seconds=10.0)

    def fetch_for_cve(self, cve_id: str) -> dict[str, Any] | None:
        """Fetch OSV advisory for a given CVE ID; returns None if OSV has no entry (404)."""
        url = OSV_VULN_URL.format(cve_id=cve_id)
        self.rate_limiter.acquire()
        try:
            resp = request_with_retry(self.session, "GET", url, max_retries=2)
            return self._normalize(cve_id, resp.json())
        except requests.HTTPError as exc:
            if exc.response is not None and exc.response.status_code == 404:
                return None
            logger.warning("OSV lookup failed for %s: %s", cve_id, exc)
            return None

    @staticmethod
    def _normalize(cve_id: str, data: dict[str, Any]) -> dict[str, Any]:
        ranges: list[dict[str, str]] = []
        for affected in data.get("affected", []):
            pkg = affected.get("package") or {}
            ecosystem = pkg.get("ecosystem", "")
            package_name = pkg.get("name", "")
            purl = pkg.get("purl", "")

            def add_range(introduced: str, fixed: str, last_affected: str) -> None:
                ranges.append(
                    {
                        "ecosystem": ecosystem,
                        "package_name": package_name,
                        "purl": purl,
                        "introduced": introduced,
                        "fixed": fixed,
                        "last_affected": last_affected,
                        "raw_range": f"{introduced}..{fixed or last_affected}".strip("."),
                        "source": "osv",
                    }
                )

            for rng in affected.get("ranges", []):
                if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                    continue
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

        return {
            "cve_id": cve_id,
            "description": data.get("details") or data.get("summary", ""),
            "ranges": ranges,
        }
