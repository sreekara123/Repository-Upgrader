from __future__ import annotations

import re
from pathlib import Path

from repo_upgrader.models import Dependency, PatternMatch

from .base import BaseScanner
from .registry import ScannerRegistry

_INSECURE_PATTERNS = [
    {
        "regex": re.compile(r"\beval\s*\("),
        "name": "eval() usage",
        "severity": "critical",
        "description": "eval() executes arbitrary code and can lead to code injection.",
        "recommendation": "Replace eval() with ast.literal_eval() or a safe parser.",
    },
    {
        "regex": re.compile(r"\bexec\s*\("),
        "name": "exec() usage",
        "severity": "critical",
        "description": "exec() executes arbitrary code strings.",
        "recommendation": "Avoid exec(). Use structured logic or importlib instead.",
    },
    {
        "regex": re.compile(r"\bpickle\.loads?\s*\("),
        "name": "pickle deserialization",
        "severity": "high",
        "description": "pickle.load/loads can execute arbitrary code during deserialization.",
        "recommendation": "Use json or a safe serialization format instead of pickle for untrusted data.",
    },
    {
        "regex": re.compile(r"subprocess\.\w+\(.*shell\s*=\s*True", re.DOTALL),
        "name": "subprocess shell=True",
        "severity": "high",
        "description": "shell=True allows shell injection if arguments are user-controlled.",
        "recommendation": "Use subprocess with shell=False (default) and pass args as a list.",
    },
    {
        "regex": re.compile(r"\bos\.system\s*\("),
        "name": "os.system() usage",
        "severity": "high",
        "description": "os.system() runs commands via the shell and is vulnerable to injection.",
        "recommendation": "Use subprocess.run() with a list of arguments instead.",
    },
    {
        "regex": re.compile(r"yaml\.load\s*\([^)]*\)"),
        "name": "yaml.load() without SafeLoader",
        "severity": "high",
        "description": "yaml.load() without Loader=SafeLoader can execute arbitrary Python objects.",
        "recommendation": "Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader).",
    },
    {
        "regex": re.compile(
            r"""(?:execute|cursor\.execute)\s*\(\s*(?:f['"]|['"].*%s|['"].*\.format\s*\()"""
        ),
        "name": "SQL string formatting",
        "severity": "critical",
        "description": "SQL queries built with string formatting are vulnerable to SQL injection.",
        "recommendation": "Use parameterized queries with placeholders.",
    },
    {
        "regex": re.compile(
            r"""(?:password|secret|api_key|token)\s*=\s*['"][^'"]{4,}['"]""",
            re.IGNORECASE,
        ),
        "name": "Hardcoded secret",
        "severity": "high",
        "description": "Hardcoded credentials or API keys in source code.",
        "recommendation": "Use environment variables or a secrets manager.",
    },
]


def _parse_requirements_txt(path: Path) -> list[Dependency]:
    deps = []
    for i, line in enumerate(path.read_text(errors="replace").splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = re.match(r"([A-Za-z0-9_.-]+)\s*(?:[=<>!~]+\s*(.+))?", line)
        if match:
            name = match.group(1)
            version = match.group(2).strip().rstrip(",") if match.group(2) else None
            deps.append(
                Dependency(
                    name=name,
                    current_version=version,
                    latest_version=None,
                    ecosystem="pypi",
                    file_path=str(path),
                    line_number=i,
                )
            )
    return deps


def _parse_pyproject_toml_deps(path: Path) -> list[Dependency]:
    """Simple parser for dependencies in pyproject.toml (PEP 621 format).

    Handles both multi-line and single-line dependency arrays, e.g.:
        dependencies = ["orjson", "aiofiles"]
        dependencies = [
            "requests>=2.28.0",
        ]
    """
    deps = []
    in_deps = False
    text = path.read_text(errors="replace")
    for i, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()

        # Match the start of a dependencies array
        dep_start = re.match(r"dependencies\s*=\s*\[(.*)$", stripped)
        if dep_start:
            remainder = dep_start.group(1).strip()
            # Single-line case: dependencies = ["orjson", "aiofiles"]
            if "]" in remainder:
                items_str = remainder[: remainder.index("]")]
                for item in items_str.split(","):
                    cleaned = item.strip().strip("\"' ")
                    if cleaned:
                        m = re.match(r"([A-Za-z0-9_.-]+)\s*(?:[=<>!~]+\s*(.+))?", cleaned)
                        if m:
                            deps.append(
                                Dependency(
                                    name=m.group(1),
                                    current_version=m.group(2).strip() if m.group(2) else None,
                                    latest_version=None,
                                    ecosystem="pypi",
                                    file_path=str(path),
                                    line_number=i,
                                )
                            )
            else:
                in_deps = True
                # There may be items on the same line after the opening bracket
                for item in remainder.split(","):
                    cleaned = item.strip().strip("\"' ")
                    if cleaned:
                        m = re.match(r"([A-Za-z0-9_.-]+)\s*(?:[=<>!~]+\s*(.+))?", cleaned)
                        if m:
                            deps.append(
                                Dependency(
                                    name=m.group(1),
                                    current_version=m.group(2).strip() if m.group(2) else None,
                                    latest_version=None,
                                    ecosystem="pypi",
                                    file_path=str(path),
                                    line_number=i,
                                )
                            )
            continue

        if in_deps:
            if "]" in stripped:
                in_deps = False
                continue
            cleaned = stripped.strip('",\' ')
            if cleaned:
                m = re.match(r"([A-Za-z0-9_.-]+)\s*(?:[=<>!~]+\s*(.+))?", cleaned)
                if m:
                    deps.append(
                        Dependency(
                            name=m.group(1),
                            current_version=m.group(2).strip().rstrip(",") if m.group(2) else None,
                            latest_version=None,
                            ecosystem="pypi",
                            file_path=str(path),
                            line_number=i,
                        )
                    )
    return deps


@ScannerRegistry.register
class PythonScanner(BaseScanner):
    @property
    def language(self) -> str:
        return "Python"

    def detect(self, repo_path: Path) -> bool:
        markers = [
            "requirements.txt",
            "pyproject.toml",
            "Pipfile",
            "setup.py",
            "setup.cfg",
        ]
        return any((repo_path / m).exists() for m in markers)

    def scan_dependencies(self, repo_path: Path) -> list[Dependency]:
        deps: list[Dependency] = []
        # requirements*.txt
        for req_file in repo_path.glob("**/requirements*.txt"):
            deps.extend(_parse_requirements_txt(req_file))
        # pyproject.toml
        for pyproj in repo_path.glob("**/pyproject.toml"):
            deps.extend(_parse_pyproject_toml_deps(pyproj))
        for dep in deps:
            try:
                dep.file_path = str(Path(dep.file_path).relative_to(repo_path))
            except ValueError:
                pass
        return deps

    def scan_patterns(self, repo_path: Path) -> list[PatternMatch]:
        matches: list[PatternMatch] = []
        for py_file in repo_path.rglob("*.py"):
            try:
                content = py_file.read_text(errors="replace")
            except OSError:
                continue
            for i, line in enumerate(content.splitlines(), start=1):
                for pattern in _INSECURE_PATTERNS:
                    if pattern["name"] == "yaml.load() without SafeLoader":
                        if pattern["regex"].search(line) and "SafeLoader" not in line and "safe_load" not in line:
                            matches.append(
                                PatternMatch(
                                    file_path=str(py_file.relative_to(repo_path)),
                                    line_number=i,
                                    pattern_name=pattern["name"],
                                    severity=pattern["severity"],
                                    description=pattern["description"],
                                    recommendation=pattern["recommendation"],
                                    code_snippet=line.strip(),
                                )
                            )
                    elif pattern["regex"].search(line):
                        matches.append(
                            PatternMatch(
                                file_path=str(py_file.relative_to(repo_path)),
                                line_number=i,
                                pattern_name=pattern["name"],
                                severity=pattern["severity"],
                                description=pattern["description"],
                                recommendation=pattern["recommendation"],
                                code_snippet=line.strip(),
                            )
                        )
        return matches
