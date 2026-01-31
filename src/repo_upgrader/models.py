from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Dependency:
    name: str
    current_version: str | None
    latest_version: str | None
    ecosystem: str  # pypi, nuget, maven, conan
    file_path: str
    line_number: int


@dataclass
class Vulnerability:
    id: str  # CVE or GHSA ID
    summary: str
    severity: str
    affected_versions: str
    fix_version: str | None


@dataclass
class PatternMatch:
    file_path: str
    line_number: int
    pattern_name: str
    severity: str  # critical, high, medium, low
    description: str
    recommendation: str
    code_snippet: str


@dataclass
class ScanResult:
    language: str
    dependencies: list[Dependency] = field(default_factory=list)
    vulnerabilities: dict[str, list[Vulnerability]] = field(default_factory=dict)
    patterns: list[PatternMatch] = field(default_factory=list)
