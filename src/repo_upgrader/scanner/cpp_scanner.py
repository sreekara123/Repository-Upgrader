from __future__ import annotations

import json
import re
from pathlib import Path

from repo_upgrader.models import Dependency, PatternMatch

from .base import BaseScanner
from .registry import ScannerRegistry

_INSECURE_PATTERNS = [
    {
        "regex": re.compile(r"\bstrcpy\s*\("),
        "name": "strcpy() usage",
        "severity": "high",
        "description": "strcpy() does not perform bounds checking and can cause buffer overflows.",
        "recommendation": "Use strncpy(), strlcpy(), or std::string instead.",
    },
    {
        "regex": re.compile(r"\bstrcat\s*\("),
        "name": "strcat() usage",
        "severity": "high",
        "description": "strcat() does not perform bounds checking and can cause buffer overflows.",
        "recommendation": "Use strncat(), strlcat(), or std::string instead.",
    },
    {
        "regex": re.compile(r"\bsprintf\s*\("),
        "name": "sprintf() usage",
        "severity": "high",
        "description": "sprintf() does not perform bounds checking and can cause buffer overflows.",
        "recommendation": "Use snprintf() or std::format (C++20) instead.",
    },
    {
        "regex": re.compile(r"\bgets\s*\("),
        "name": "gets() usage",
        "severity": "critical",
        "description": "gets() is inherently unsafe — removed in C11.",
        "recommendation": "Use fgets() with an explicit buffer size.",
    },
    {
        "regex": re.compile(r"\bscanf\s*\(\s*[\"']%s[\"']"),
        "name": "Unbounded scanf %s",
        "severity": "high",
        "description": "scanf with %s has no length limit and can overflow the buffer.",
        "recommendation": "Use a width specifier (e.g., %255s) or fgets().",
    },
    {
        "regex": re.compile(r"\bsystem\s*\("),
        "name": "system() usage",
        "severity": "high",
        "description": "system() executes shell commands and is vulnerable to injection.",
        "recommendation": "Use exec-family functions or a safer API.",
    },
    {
        "regex": re.compile(r"\brand\s*\(\s*\)"),
        "name": "rand() for security",
        "severity": "medium",
        "description": "rand() is not cryptographically secure.",
        "recommendation": "Use a CSPRNG such as <random> with std::random_device.",
    },
]


def _parse_conanfile_txt(path: Path) -> list[Dependency]:
    """Parse a conanfile.txt [requires] section."""
    deps = []
    in_requires = False
    for i, line in enumerate(path.read_text(errors="replace").splitlines(), start=1):
        stripped = line.strip()
        if stripped == "[requires]":
            in_requires = True
            continue
        if stripped.startswith("["):
            in_requires = False
            continue
        if in_requires and stripped and not stripped.startswith("#"):
            parts = stripped.split("/")
            name = parts[0]
            version = parts[1] if len(parts) > 1 else None
            deps.append(
                Dependency(
                    name=name,
                    current_version=version,
                    latest_version=None,
                    ecosystem="conan",
                    file_path=str(path),
                    line_number=i,
                )
            )
    return deps


def _parse_vcpkg_json(path: Path) -> list[Dependency]:
    """Parse a vcpkg.json manifest."""
    deps = []
    try:
        data = json.loads(path.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError):
        return deps

    text = path.read_text(errors="replace")
    lines = text.splitlines()

    for dep_entry in data.get("dependencies", []):
        if isinstance(dep_entry, str):
            name = dep_entry
            version = None
        elif isinstance(dep_entry, dict):
            name = dep_entry.get("name", "")
            version = dep_entry.get("version>=") or dep_entry.get("version", None)
        else:
            continue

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
                ecosystem="conan",
                file_path=str(path),
                line_number=line_num,
            )
        )
    return deps


@ScannerRegistry.register
class CppScanner(BaseScanner):
    @property
    def language(self) -> str:
        return "C++"

    def detect(self, repo_path: Path) -> bool:
        return (
            any(repo_path.rglob("CMakeLists.txt"))
            or any(repo_path.rglob("conanfile.txt"))
            or any(repo_path.rglob("vcpkg.json"))
            or any(repo_path.rglob("*.cpp"))
            or any(repo_path.rglob("*.c"))
        )

    def scan_dependencies(self, repo_path: Path) -> list[Dependency]:
        deps: list[Dependency] = []
        for conan in repo_path.rglob("conanfile.txt"):
            deps.extend(_parse_conanfile_txt(conan))
        for vcpkg in repo_path.rglob("vcpkg.json"):
            deps.extend(_parse_vcpkg_json(vcpkg))
        for dep in deps:
            try:
                dep.file_path = str(Path(dep.file_path).relative_to(repo_path))
            except ValueError:
                pass
        return deps

    def scan_patterns(self, repo_path: Path) -> list[PatternMatch]:
        matches: list[PatternMatch] = []
        for ext in ("*.c", "*.cpp", "*.cc", "*.cxx", "*.h", "*.hpp"):
            for src_file in repo_path.rglob(ext):
                try:
                    content = src_file.read_text(errors="replace")
                except OSError:
                    continue
                for i, line in enumerate(content.splitlines(), start=1):
                    for pattern in _INSECURE_PATTERNS:
                        if pattern["regex"].search(line):
                            matches.append(
                                PatternMatch(
                                    file_path=str(src_file.relative_to(repo_path)),
                                    line_number=i,
                                    pattern_name=pattern["name"],
                                    severity=pattern["severity"],
                                    description=pattern["description"],
                                    recommendation=pattern["recommendation"],
                                    code_snippet=line.strip(),
                                )
                            )
        return matches
