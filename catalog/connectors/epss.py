"""FIRST EPSS REST API connector for 30-day exploitation probabilities."""

from typing import Any

import requests

from catalog.rate_limiter import SlidingWindowRateLimiter, request_with_retry

EPSS_URL = "https://api.first.org/data/v1/epss"


class EpssConnector:
    """Fetches EPSS scores and percentiles for CVE IDs in batches."""

    def __init__(self, session: requests.Session | None = None):
        self.session = session or requests.Session()
        self.rate_limiter = SlidingWindowRateLimiter(max_calls=20, period_seconds=10.0)

    def fetch_for_cves(self, cve_ids: list[str], batch_size: int = 50) -> list[dict[str, Any]]:
        """Fetch EPSS scores for a list of CVE IDs."""
        if not cve_ids:
            return []

        results: list[dict[str, Any]] = []
        for i in range(0, len(cve_ids), batch_size):
            batch = cve_ids[i : i + batch_size]
            resp = request_with_retry(
                self.session,
                "GET",
                EPSS_URL,
                rate_limiter=self.rate_limiter,
                params={"cve": ",".join(batch)},
            )
            for item in resp.json().get("data", []):
                cve_id = item.get("cve")
                if not cve_id:
                    continue
                results.append(
                    {
                        "cve_id": cve_id,
                        "epss_score": _to_float(item.get("epss")),
                        "epss_percentile": _to_float(item.get("percentile")),
                    }
                )
        return results


def _to_float(val: Any) -> float | None:
    try:
        return float(val) if val is not None else None
    except (TypeError, ValueError):
        return None
