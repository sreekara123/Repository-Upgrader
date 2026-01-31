from repo_upgrader.models import (
    Dependency,
    PatternMatch,
    ScanResult,
    Vulnerability,
)
from repo_upgrader.report.markdown import generate_report


def test_generate_report_basic():
    results = [
        ScanResult(
            language="Python",
            dependencies=[
                Dependency(
                    name="flask",
                    current_version="2.0.0",
                    latest_version="3.0.0",
                    ecosystem="pypi",
                    file_path="requirements.txt",
                    line_number=1,
                ),
                Dependency(
                    name="requests",
                    current_version="2.31.0",
                    latest_version="2.31.0",
                    ecosystem="pypi",
                    file_path="requirements.txt",
                    line_number=2,
                ),
            ],
            vulnerabilities={
                "flask": [
                    Vulnerability(
                        id="CVE-2023-1234",
                        summary="Test vuln",
                        severity="high",
                        affected_versions=">= 0, < 2.3.0",
                        fix_version="2.3.0",
                    )
                ]
            },
            patterns=[
                PatternMatch(
                    file_path="app.py",
                    line_number=10,
                    pattern_name="eval() usage",
                    severity="critical",
                    description="eval() is dangerous",
                    recommendation="Use ast.literal_eval()",
                    code_snippet="eval(user_input)",
                )
            ],
        )
    ]

    report = generate_report("https://github.com/owner/myrepo", results)

    assert "# Upgrade Report: myrepo" in report
    assert "https://github.com/owner/myrepo" in report
    assert "| Python |" in report
    assert "flask" in report
    assert "3.0.0" in report
    assert "CVE-2023-1234" in report
    assert "eval() usage" in report
    assert "ast.literal_eval()" in report


def test_generate_report_empty():
    results = [ScanResult(language="Python")]
    report = generate_report("https://github.com/owner/empty", results)
    assert "# Upgrade Report: empty" in report
    assert "No issues found." in report


def test_generate_report_multiple_languages():
    results = [
        ScanResult(
            language="Python",
            dependencies=[
                Dependency("flask", "2.0", "3.0", "pypi", "requirements.txt", 1)
            ],
        ),
        ScanResult(
            language="Java",
            dependencies=[
                Dependency("org.spring:core", "5.0", "6.0", "maven", "pom.xml", 5)
            ],
        ),
    ]
    report = generate_report("https://github.com/owner/multi", results)
    assert "## Python" in report
    assert "## Java" in report


def test_severity_sorting_in_patterns():
    patterns = [
        PatternMatch("a.py", 1, "low-sev", "low", "d", "r", "code"),
        PatternMatch("b.py", 2, "critical-sev", "critical", "d", "r", "code"),
        PatternMatch("c.py", 3, "medium-sev", "medium", "d", "r", "code"),
    ]
    results = [ScanResult(language="Python", patterns=patterns)]
    report = generate_report("https://github.com/owner/repo", results)

    # critical should appear before low in the table
    crit_pos = report.index("critical-sev")
    low_pos = report.index("low-sev")
    assert crit_pos < low_pos
