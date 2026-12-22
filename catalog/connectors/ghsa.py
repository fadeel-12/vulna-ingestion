"""GitHub Security Advisories (GHSA) GraphQL delta connector with dummy-token fallback."""

import logging
from datetime import datetime, timezone
from typing import Any

import requests
from django.conf import settings
from django.utils.dateparse import parse_datetime

from catalog.rate_limiter import SlidingWindowRateLimiter, request_with_retry

logger = logging.getLogger(__name__)
GITHUB_GRAPHQL_URL = "https://api.github.com/graphql"

GHSA_QUERY = """
query($updatedSince: DateTime!, $after: String) {
  securityAdvisories(first: 50, updatedSince: $updatedSince, after: $after) {
    pageInfo {
      hasNextPage
      endCursor
    }
    nodes {
      ghsaId
      summary
      description
      severity
      updatedAt
      publishedAt
      cvss {
        score
        vectorString
      }
      cwes(first: 10) {
        nodes {
          cweId
        }
      }
      identifiers {
        type
        value
      }
      vulnerabilities(first: 20) {
        nodes {
          package {
            ecosystem
            name
          }
          vulnerableVersionRange
          firstPatchedVersion {
            identifier
          }
        }
      }
    }
  }
}
"""


class GhsaConnector:
    """Fetches security advisories from GitHub GraphQL API (or dummy mock when token='dummy')."""

    def __init__(self, token: str | None = None, session: requests.Session | None = None):
        self.token = token if token is not None else settings.GITHUB_TOKEN
        self.session = session or requests.Session()
        self.rate_limiter = SlidingWindowRateLimiter(max_calls=30, period_seconds=60.0)

    @property
    def is_dummy_mode(self) -> bool:
        return not self.token or self.token.strip().lower() in ("dummy", "changeme", "")

    def fetch_delta(self, updated_since: datetime) -> list[dict[str, Any]]:
        if self.is_dummy_mode:
            logger.info("GITHUB_TOKEN is dummy/unset; returning mock GHSA advisories for local dev.")
            return self._dummy_records()

        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        }
        since_iso = updated_since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        records: list[dict[str, Any]] = []
        cursor: str | None = None

        while True:
            payload = {
                "query": GHSA_QUERY,
                "variables": {"updatedSince": since_iso, "after": cursor},
            }
            resp = request_with_retry(
                self.session,
                "POST",
                GITHUB_GRAPHQL_URL,
                rate_limiter=self.rate_limiter,
                headers=headers,
                json=payload,
            )
            body = resp.json()
            if body.get("errors"):
                messages = "; ".join(err.get("message", str(err)) for err in body["errors"])
                raise RuntimeError(f"GitHub GraphQL error: {messages}")
            advisories = body.get("data", {}).get("securityAdvisories", {})
            for node in advisories.get("nodes", []):
                normalized = self._normalize(node)
                if normalized:
                    records.append(normalized)

            page_info = advisories.get("pageInfo", {})
            if not page_info.get("hasNextPage"):
                break
            cursor = page_info.get("endCursor")

        return records

    @staticmethod
    def _normalize(node: dict[str, Any]) -> dict[str, Any] | None:
        cve_id = next(
            (i.get("value") for i in node.get("identifiers", []) if i.get("type") == "CVE"),
            None,
        )
        if not cve_id:
            return None

        cvss = node.get("cvss") or {}
        cwes = [c.get("cweId") for c in node.get("cwes", {}).get("nodes", []) if c.get("cweId")]
        ranges = []
        for v in node.get("vulnerabilities", {}).get("nodes", []):
            pkg = v.get("package") or {}
            patched = (v.get("firstPatchedVersion") or {}).get("identifier", "")
            ranges.append(
                {
                    "ecosystem": pkg.get("ecosystem", ""),
                    "package_name": pkg.get("name", ""),
                    "purl": "",
                    "introduced": "",
                    "fixed": patched,
                    "last_affected": "",
                    "raw_range": v.get("vulnerableVersionRange", ""),
                    "source": "ghsa",
                }
            )

        return {
            "cve_id": cve_id,
            "description": node.get("description") or node.get("summary", ""),
            "cvss_score": cvss.get("score"),
            "cvss_vector": cvss.get("vectorString") or "",
            "cvss_severity": node.get("severity", ""),
            "cwe_ids": cwes,
            "published_at": parse_datetime(node.get("publishedAt", "")),
            "source_updated_at": parse_datetime(node.get("updatedAt", "")),
            "ranges": ranges,
        }

    @staticmethod
    def _dummy_records() -> list[dict[str, Any]]:
        """Deterministic sample advisory used when GITHUB_TOKEN=dummy."""
        now = datetime.now(timezone.utc)
        return [
            {
                "cve_id": "CVE-2021-44228",
                "description": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP.",
                "cvss_score": 10.0,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "cvss_severity": "CRITICAL",
                "cwe_ids": ["CWE-502", "CWE-400"],
                "published_at": now,
                "source_updated_at": now,
                "ranges": [
                    {
                        "ecosystem": "MAVEN",
                        "package_name": "org.apache.logging.log4j:log4j-core",
                        "purl": "pkg:maven/org.apache.logging.log4j/log4j-core",
                        "introduced": "2.0-beta9",
                        "fixed": "2.15.0",
                        "last_affected": "",
                        "raw_range": ">= 2.0-beta9, < 2.15.0",
                        "source": "ghsa",
                    }
                ],
            }
        ]
