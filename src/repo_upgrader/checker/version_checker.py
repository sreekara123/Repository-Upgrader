from __future__ import annotations

import logging
import re

import requests
from packaging.version import InvalidVersion, Version

logger = logging.getLogger(__name__)

_SESSION = requests.Session()
_SESSION.headers.update({"Accept": "application/json"})


def _best_stable_version(versions: list[str]) -> str | None:
    """Return the highest non-prerelease version string, or None."""
    parsed: list[tuple[Version, str]] = []
    for v in versions:
        try:
            pv = Version(v)
            if not pv.is_prerelease and not pv.is_devrelease:
                parsed.append((pv, v))
        except InvalidVersion:
            continue
    if not parsed:
        return None
    parsed.sort(key=lambda x: x[0])
    return parsed[-1][1]


def get_latest_version(package: str, ecosystem: str) -> str | None:
    """Look up the latest stable version for a package in the given ecosystem."""
    try:
        if ecosystem == "pypi":
            return _get_pypi_latest(package)
        elif ecosystem == "nuget":
            return _get_nuget_latest(package)
        elif ecosystem == "maven":
            return _get_maven_latest(package)
        else:
            return None
    except Exception:
        logger.debug("Failed to fetch latest version for %s (%s)", package, ecosystem, exc_info=True)
        return None


def _get_pypi_latest(package: str) -> str | None:
    resp = _SESSION.get(f"https://pypi.org/pypi/{package}/json", timeout=10)
    if resp.status_code != 200:
        return None
    data = resp.json()
    return data.get("info", {}).get("version")


def _get_nuget_latest(package: str) -> str | None:
    resp = _SESSION.get(
        f"https://api.nuget.org/v3-flatcontainer/{package.lower()}/index.json",
        timeout=10,
    )
    if resp.status_code != 200:
        return None
    versions = resp.json().get("versions", [])
    return _best_stable_version(versions)


def _get_maven_latest(package: str) -> str | None:
    # package format: "group_id:artifact_id"
    parts = package.split(":")
    if len(parts) != 2:
        return None
    group_id, artifact_id = parts
    resp = _SESSION.get(
        "https://search.maven.org/solrsearch/select",
        params={"q": f"g:{group_id} AND a:{artifact_id}", "rows": 1, "wt": "json"},
        timeout=10,
    )
    if resp.status_code != 200:
        return None
    docs = resp.json().get("response", {}).get("docs", [])
    if docs:
        return docs[0].get("latestVersion")
    return None
