from __future__ import annotations

import logging

import requests

from repo_upgrader.models import Vulnerability

logger = logging.getLogger(__name__)

_SESSION = requests.Session()

# Maps our ecosystem names to OSV ecosystem names
_ECOSYSTEM_MAP = {
    "pypi": "PyPI",
    "nuget": "NuGet",
    "maven": "Maven",
    "conan": "ConanCenter",
}


def check_vulnerabilities(
    package: str, version: str | None, ecosystem: str
) -> list[Vulnerability]:
    """Query OSV.dev for known vulnerabilities affecting a package+version."""
    osv_ecosystem = _ECOSYSTEM_MAP.get(ecosystem)
    if not osv_ecosystem:
        return []

    payload: dict = {"package": {"name": package, "ecosystem": osv_ecosystem}}
    if version:
        payload["version"] = version

    try:
        resp = _SESSION.post(
            "https://api.osv.dev/v1/query",
            json=payload,
            timeout=15,
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
    except Exception:
        logger.debug("OSV query failed for %s", package, exc_info=True)
        return []

    vulns: list[Vulnerability] = []
    for entry in data.get("vulns", []):
        vuln_id = entry.get("id", "")
        summary = entry.get("summary", "No summary available")

        # Extract severity
        severity = "unknown"
        for sev in entry.get("severity", []):
            if sev.get("type") == "CVSS_V3":
                score_str = sev.get("score", "")
                severity = _cvss_to_label(score_str)
                break
        if severity == "unknown":
            db_severity = entry.get("database_specific", {}).get("severity")
            if db_severity:
                severity = db_severity.lower()

        # Extract affected version range and fix version
        affected_str = ""
        fix_version = None
        for affected in entry.get("affected", []):
            for r in affected.get("ranges", []):
                for event in r.get("events", []):
                    if "introduced" in event:
                        affected_str = f">= {event['introduced']}"
                    if "fixed" in event:
                        fix_version = event["fixed"]
                        affected_str += f", < {fix_version}"

        vulns.append(
            Vulnerability(
                id=vuln_id,
                summary=summary,
                severity=severity,
                affected_versions=affected_str,
                fix_version=fix_version,
            )
        )

    return vulns


def _cvss_to_label(cvss_vector: str) -> str:
    """Convert a CVSS v3 vector string to a severity label based on its score."""
    # Try to extract the base score from common formats
    # CVSS vectors don't directly contain the score, so fall back to "unknown"
    return "unknown"
