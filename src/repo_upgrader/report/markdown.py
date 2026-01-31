from __future__ import annotations

from datetime import datetime, timezone

from repo_upgrader.models import ScanResult

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}


def generate_report(repo_url: str, results: list[ScanResult]) -> str:
    """Generate a structured Markdown report from scan results."""
    lines: list[str] = []

    repo_name = repo_url.rstrip("/").split("/")[-1].removesuffix(".git")
    lines.append(f"# Upgrade Report: {repo_name}")
    lines.append("")
    lines.append(f"**Repository:** {repo_url}")
    lines.append(f"**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    lines.append("")

    # Summary table
    lines.append("## Summary")
    lines.append("")
    lines.append("| Language | Dependencies | Vulnerabilities | Insecure Patterns |")
    lines.append("|----------|-------------|-----------------|-------------------|")
    for result in results:
        vuln_count = sum(len(v) for v in result.vulnerabilities.values())
        lines.append(
            f"| {result.language} | {len(result.dependencies)} "
            f"| {vuln_count} | {len(result.patterns)} |"
        )
    lines.append("")

    # Per-language sections
    for result in results:
        lines.append(f"## {result.language}")
        lines.append("")

        # Dependencies
        if result.dependencies:
            lines.append("### Dependency Upgrades")
            lines.append("")

            outdated = [d for d in result.dependencies if d.latest_version and d.current_version != d.latest_version]
            up_to_date = [d for d in result.dependencies if d.latest_version and d.current_version == d.latest_version]
            unknown = [d for d in result.dependencies if not d.latest_version]

            if outdated:
                lines.append("#### Outdated")
                lines.append("")
                lines.append("| Package | Current | Latest | File | Line |")
                lines.append("|---------|---------|--------|------|------|")
                for dep in outdated:
                    lines.append(
                        f"| {dep.name} | {dep.current_version or 'N/A'} "
                        f"| {dep.latest_version} | `{dep.file_path}` | {dep.line_number} |"
                    )
                lines.append("")

                lines.append("**Upgrade steps:**")
                lines.append("")
                for i, dep in enumerate(outdated, start=1):
                    current = dep.current_version or "unpinned"
                    lines.append(f"{i}. Update `{dep.name}` from `{current}` to `{dep.latest_version}` in `{dep.file_path}`")
                lines.append("")

            if up_to_date:
                lines.append(f"#### Up to Date ({len(up_to_date)} packages)")
                lines.append("")
                for dep in up_to_date:
                    lines.append(f"- {dep.name} ({dep.current_version})")
                lines.append("")

            if unknown:
                lines.append(f"#### Version Unknown ({len(unknown)} packages)")
                lines.append("")
                for dep in unknown:
                    lines.append(f"- {dep.name} ({dep.current_version or 'no version specified'})")
                lines.append("")

        # Vulnerabilities
        vuln_count = sum(len(v) for v in result.vulnerabilities.values())
        if vuln_count > 0:
            lines.append("### Known Vulnerabilities")
            lines.append("")
            for dep_name, vulns in sorted(result.vulnerabilities.items()):
                if not vulns:
                    continue
                sorted_vulns = sorted(vulns, key=lambda v: _SEVERITY_ORDER.get(v.severity, 99))
                lines.append(f"#### {dep_name}")
                lines.append("")
                for vuln in sorted_vulns:
                    lines.append(f"- **{vuln.id}** ({vuln.severity}): {vuln.summary}")
                    if vuln.affected_versions:
                        lines.append(f"  - Affected: {vuln.affected_versions}")
                    if vuln.fix_version:
                        lines.append(f"  - Fix: upgrade to `{vuln.fix_version}`")
                lines.append("")

        # Insecure patterns
        if result.patterns:
            sorted_patterns = sorted(
                result.patterns,
                key=lambda p: _SEVERITY_ORDER.get(p.severity, 99),
            )
            lines.append("### Insecure Code Patterns")
            lines.append("")
            lines.append("| Severity | Pattern | File | Line | Recommendation |")
            lines.append("|----------|---------|------|------|----------------|")
            for pm in sorted_patterns:
                lines.append(
                    f"| {pm.severity} | {pm.pattern_name} "
                    f"| `{pm.file_path}` | {pm.line_number} | {pm.recommendation} |"
                )
            lines.append("")

            lines.append("**Details:**")
            lines.append("")
            for pm in sorted_patterns:
                lines.append(f"- **{pm.pattern_name}** in `{pm.file_path}:{pm.line_number}`")
                lines.append(f"  ```")
                lines.append(f"  {pm.code_snippet}")
                lines.append(f"  ```")
                lines.append(f"  {pm.description}")
                lines.append(f"  *Recommendation:* {pm.recommendation}")
                lines.append("")

        if not result.dependencies and not result.patterns and vuln_count == 0:
            lines.append("No issues found.")
            lines.append("")

    lines.append("---")
    lines.append("*Generated by [Repository Upgrader](https://github.com/repo-upgrader)*")
    lines.append("")

    return "\n".join(lines)
