from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from repo_upgrader.models import Dependency, PatternMatch

from .base import BaseScanner
from .registry import ScannerRegistry

_INSECURE_PATTERNS = [
    {
        "regex": re.compile(r"SqlCommand\s*\(.*\+"),
        "name": "SqlCommand string concatenation",
        "severity": "critical",
        "description": "SQL queries built with string concatenation are vulnerable to SQL injection.",
        "recommendation": "Use SqlParameter with parameterized queries.",
    },
    {
        "regex": re.compile(r"BinaryFormatter"),
        "name": "BinaryFormatter usage",
        "severity": "high",
        "description": "BinaryFormatter is insecure and can lead to remote code execution during deserialization.",
        "recommendation": "Use System.Text.Json or JsonSerializer instead.",
    },
    {
        "regex": re.compile(r"MD5\.Create|SHA1\.Create|MD5CryptoServiceProvider|SHA1CryptoServiceProvider"),
        "name": "Weak hash algorithm (MD5/SHA1)",
        "severity": "medium",
        "description": "MD5 and SHA-1 are cryptographically broken.",
        "recommendation": "Use SHA256 or SHA512 instead.",
    },
    {
        "regex": re.compile(r"\bWebClient\b"),
        "name": "WebClient usage",
        "severity": "low",
        "description": "WebClient is legacy and lacks modern security features.",
        "recommendation": "Use HttpClient with proper timeout and certificate validation.",
    },
    {
        "regex": re.compile(
            r"""(?:ConnectionString|Password|Secret|ApiKey)\s*=\s*['"][^'"]{4,}['"]""",
            re.IGNORECASE,
        ),
        "name": "Hardcoded connection string/secret",
        "severity": "high",
        "description": "Hardcoded secrets or connection strings in source code.",
        "recommendation": "Use appsettings.json with user secrets, or Azure Key Vault.",
    },
]


def _parse_csproj(path: Path) -> list[Dependency]:
    """Parse PackageReference elements from a .csproj file."""
    deps = []
    try:
        tree = ET.parse(path)
    except ET.ParseError:
        return deps

    text = path.read_text(errors="replace")
    lines = text.splitlines()

    for elem in tree.iter("PackageReference"):
        name = elem.get("Include", "")
        version = elem.get("Version")
        if not name:
            continue

        line_num = 1
        for i, line in enumerate(lines, start=1):
            if name in line and "PackageReference" in line:
                line_num = i
                break

        deps.append(
            Dependency(
                name=name,
                current_version=version,
                latest_version=None,
                ecosystem="nuget",
                file_path=str(path),
                line_number=line_num,
            )
        )
    return deps


def _parse_packages_config(path: Path) -> list[Dependency]:
    """Parse a packages.config XML file."""
    deps = []
    try:
        tree = ET.parse(path)
    except ET.ParseError:
        return deps

    text = path.read_text(errors="replace")
    lines = text.splitlines()

    for elem in tree.iter("package"):
        name = elem.get("id", "")
        version = elem.get("version")
        if not name:
            continue

        line_num = 1
        for i, line in enumerate(lines, start=1):
            if name in line:
                line_num = i
                break

        deps.append(
            Dependency(
                name=name,
                current_version=version,
                latest_version=None,
                ecosystem="nuget",
                file_path=str(path),
                line_number=line_num,
            )
        )
    return deps


@ScannerRegistry.register
class DotNetScanner(BaseScanner):
    @property
    def language(self) -> str:
        return ".NET C#"

    def detect(self, repo_path: Path) -> bool:
        return any(repo_path.rglob("*.csproj")) or any(repo_path.rglob("packages.config"))

    def scan_dependencies(self, repo_path: Path) -> list[Dependency]:
        deps: list[Dependency] = []
        for csproj in repo_path.rglob("*.csproj"):
            deps.extend(_parse_csproj(csproj))
        for pkgconf in repo_path.rglob("packages.config"):
            deps.extend(_parse_packages_config(pkgconf))
        for dep in deps:
            try:
                dep.file_path = str(Path(dep.file_path).relative_to(repo_path))
            except ValueError:
                pass
        return deps

    def scan_patterns(self, repo_path: Path) -> list[PatternMatch]:
        matches: list[PatternMatch] = []
        for cs_file in repo_path.rglob("*.cs"):
            try:
                content = cs_file.read_text(errors="replace")
            except OSError:
                continue
            for i, line in enumerate(content.splitlines(), start=1):
                for pattern in _INSECURE_PATTERNS:
                    if pattern["regex"].search(line):
                        matches.append(
                            PatternMatch(
                                file_path=str(cs_file.relative_to(repo_path)),
                                line_number=i,
                                pattern_name=pattern["name"],
                                severity=pattern["severity"],
                                description=pattern["description"],
                                recommendation=pattern["recommendation"],
                                code_snippet=line.strip(),
                            )
                        )
        return matches
