from unittest.mock import MagicMock, patch

from repo_upgrader.checker.version_checker import get_latest_version
from repo_upgrader.checker.vuln_checker import check_vulnerabilities


class TestVersionChecker:
    @patch("repo_upgrader.checker.version_checker._SESSION")
    def test_pypi_latest(self, mock_session):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"info": {"version": "2.31.0"}}
        mock_session.get.return_value = mock_resp

        result = get_latest_version("requests", "pypi")
        assert result == "2.31.0"
        mock_session.get.assert_called_once()

    @patch("repo_upgrader.checker.version_checker._SESSION")
    def test_pypi_not_found(self, mock_session):
        mock_resp = MagicMock()
        mock_resp.status_code = 404
        mock_session.get.return_value = mock_resp

        result = get_latest_version("nonexistent-pkg-xyz", "pypi")
        assert result is None

    @patch("repo_upgrader.checker.version_checker._SESSION")
    def test_nuget_latest(self, mock_session):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"versions": ["12.0.3", "13.0.1", "13.0.2-beta1"]}
        mock_session.get.return_value = mock_resp

        result = get_latest_version("Newtonsoft.Json", "nuget")
        assert result == "13.0.1"

    @patch("repo_upgrader.checker.version_checker._SESSION")
    def test_maven_latest(self, mock_session):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "response": {"docs": [{"latestVersion": "5.3.30"}]}
        }
        mock_session.get.return_value = mock_resp

        result = get_latest_version("org.springframework:spring-core", "maven")
        assert result == "5.3.30"

    def test_unknown_ecosystem(self):
        result = get_latest_version("foo", "unknown")
        assert result is None


class TestVulnChecker:
    @patch("repo_upgrader.checker.vuln_checker._SESSION")
    def test_vuln_found(self, mock_session):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "vulns": [
                {
                    "id": "GHSA-1234-5678",
                    "summary": "Test vulnerability",
                    "severity": [],
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "ranges": [
                                {
                                    "events": [
                                        {"introduced": "0"},
                                        {"fixed": "2.0.0"},
                                    ]
                                }
                            ]
                        }
                    ],
                }
            ]
        }
        mock_session.post.return_value = mock_resp

        vulns = check_vulnerabilities("requests", "1.0.0", "pypi")
        assert len(vulns) == 1
        assert vulns[0].id == "GHSA-1234-5678"
        assert vulns[0].severity == "high"
        assert vulns[0].fix_version == "2.0.0"

    @patch("repo_upgrader.checker.vuln_checker._SESSION")
    def test_no_vulns(self, mock_session):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {}
        mock_session.post.return_value = mock_resp

        vulns = check_vulnerabilities("safe-package", "1.0.0", "pypi")
        assert len(vulns) == 0

    def test_unknown_ecosystem(self):
        vulns = check_vulnerabilities("foo", "1.0", "unknown")
        assert len(vulns) == 0

    @patch("repo_upgrader.checker.vuln_checker._SESSION")
    def test_api_error(self, mock_session):
        mock_resp = MagicMock()
        mock_resp.status_code = 500
        mock_session.post.return_value = mock_resp

        vulns = check_vulnerabilities("requests", "1.0.0", "pypi")
        assert len(vulns) == 0
