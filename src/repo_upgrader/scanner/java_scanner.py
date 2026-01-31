from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from repo_upgrader.models import Dependency, PatternMatch

from .base import BaseScanner
from .registry import ScannerRegistry

_INSECURE_PATTERNS = [
    {
        "regex": re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("),
        "name": "Runtime.exec() usage",
        "severity": "high",
        "description": "Runtime.exec() can lead to command injection if arguments are user-controlled.",
        "recommendation": "Use ProcessBuilder with explicit argument lists instead.",
    },
    {
        "regex": re.compile(
            r"""(?:executeQuery|executeUpdate|prepareStatement)\s*\(\s*(?:.*\+|String\.format)"""
        ),
        "name": "SQL concatenation",
        "severity": "critical",
        "description": "SQL queries built with string concatenation are vulnerable to SQL injection.",
        "recommendation": "Use PreparedStatement with parameterized queries.",
    },
    {
        "regex": re.compile(r"MessageDigest\.getInstance\s*\(\s*[\"'](?:MD5|SHA-?1)[\"']"),
        "name": "Weak hash algorithm (MD5/SHA1)",
        "severity": "medium",
        "description": "MD5 and SHA-1 are cryptographically broken.",
        "recommendation": "Use SHA-256 or SHA-3 instead.",
    },
    {
        "regex": re.compile(r"\bjava\.util\.Random\b"),
        "name": "java.util.Random for security",
        "severity": "medium",
        "description": "java.util.Random is not cryptographically secure.",
        "recommendation": "Use java.security.SecureRandom for security-sensitive operations.",
    },
    {
        "regex": re.compile(r"ObjectInputStream\s*\("),
        "name": "ObjectInputStream deserialization",
        "severity": "high",
        "description": "Deserializing untrusted data via ObjectInputStream can lead to remote code execution.",
        "recommendation": "Validate/filter classes before deserialization or use a safe format like JSON.",
    },
    {
        "regex": re.compile(
            r"""(?:password|secret|api_key|token)\s*=\s*['"][^'"]{4,}['"]""",
            re.IGNORECASE,
        ),
        "name": "Hardcoded credentials",
        "severity": "high",
        "description": "Hardcoded credentials in source code.",
        "recommendation": "Use environment variables or a secrets/config management system.",
    },
]


def _parse_pom_xml(path: Path) -> list[Dependency]:
    """Parse dependencies from a Maven pom.xml file."""
    deps = []
    try:
        tree = ET.parse(path)
    except ET.ParseError:
        return deps

    root = tree.getroot()
    # Handle Maven namespace
    ns_match = re.match(r"\{(.+)\}", root.tag)
    ns = ns_match.group(1) if ns_match else ""
    prefix = f"{{{ns}}}" if ns else ""

    text = path.read_text(errors="replace")
    lines = text.splitlines()

    for dep_elem in root.iter(f"{prefix}dependency"):
        group_id = dep_elem.findtext(f"{prefix}groupId", "")
        artifact_id = dep_elem.findtext(f"{prefix}artifactId", "")
        version = dep_elem.findtext(f"{prefix}version")

        if not group_id or not artifact_id:
            continue

        # Find line number of the artifact in the source
        line_num = 1
        for i, line in enumerate(lines, start=1):
            if artifact_id in line:
                line_num = i
                break

        name = f"{group_id}:{artifact_id}"
        deps.append(
            Dependency(
                name=name,
                current_version=version,
                latest_version=None,
                ecosystem="maven",
                file_path=str(path),
                line_number=line_num,
            )
        )
    return deps


def _parse_build_gradle(path: Path) -> list[Dependency]:
    """Parse dependencies from a Gradle build file (simple regex-based)."""
    deps = []
    text = path.read_text(errors="replace")
    # Match patterns like: implementation 'group:artifact:version'
    pattern = re.compile(
        r"""(?:implementation|api|compile|testImplementation|runtimeOnly)\s+['"]([^:'"]+):([^:'"]+):([^'"]+)['"]"""
    )
    for i, line in enumerate(text.splitlines(), start=1):
        match = pattern.search(line)
        if match:
            group_id, artifact_id, version = match.groups()
            deps.append(
                Dependency(
                    name=f"{group_id}:{artifact_id}",
                    current_version=version,
                    latest_version=None,
                    ecosystem="maven",
                    file_path=str(path),
                    line_number=i,
                )
            )
    return deps


@ScannerRegistry.register
class JavaScanner(BaseScanner):
    @property
    def language(self) -> str:
        return "Java"

    def detect(self, repo_path: Path) -> bool:
        return any(repo_path.rglob("pom.xml")) or any(repo_path.rglob("build.gradle"))

    def scan_dependencies(self, repo_path: Path) -> list[Dependency]:
        deps: list[Dependency] = []
        for pom in repo_path.rglob("pom.xml"):
            deps.extend(_parse_pom_xml(pom))
        for gradle in repo_path.rglob("build.gradle"):
            deps.extend(_parse_build_gradle(gradle))
        for dep in deps:
            try:
                dep.file_path = str(Path(dep.file_path).relative_to(repo_path))
            except ValueError:
                pass
        return deps

    def scan_patterns(self, repo_path: Path) -> list[PatternMatch]:
        matches: list[PatternMatch] = []
        for java_file in repo_path.rglob("*.java"):
            try:
                content = java_file.read_text(errors="replace")
            except OSError:
                continue
            for i, line in enumerate(content.splitlines(), start=1):
                for pattern in _INSECURE_PATTERNS:
                    if pattern["regex"].search(line):
                        matches.append(
                            PatternMatch(
                                file_path=str(java_file.relative_to(repo_path)),
                                line_number=i,
                                pattern_name=pattern["name"],
                                severity=pattern["severity"],
                                description=pattern["description"],
                                recommendation=pattern["recommendation"],
                                code_snippet=line.strip(),
                            )
                        )
        return matches
