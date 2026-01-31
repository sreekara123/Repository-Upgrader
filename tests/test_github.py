import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from repo_upgrader.git.github import GitHubPlatform, _parse_github_owner_repo


class TestParseGitHubUrl:
    def test_parse_https(self):
        owner, repo = _parse_github_owner_repo("https://github.com/owner/repo")
        assert owner == "owner"
        assert repo == "repo"

    def test_parse_https_trailing_slash(self):
        owner, repo = _parse_github_owner_repo("https://github.com/owner/repo/")
        assert owner == "owner"
        assert repo == "repo"

    def test_parse_invalid(self):
        with pytest.raises(ValueError, match="Cannot parse"):
            _parse_github_owner_repo("https://gitlab.com/owner/repo")


class TestGitHubPlatform:
    @patch("repo_upgrader.git.github.gitpython.Repo")
    def test_clone_repo(self, mock_repo_cls):
        platform = GitHubPlatform()
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            result = platform.clone_repo(
                "https://github.com/owner/myrepo", "main", dest
            )
            assert result == dest / "myrepo"
            mock_repo_cls.clone_from.assert_called_once_with(
                "https://github.com/owner/myrepo",
                str(dest / "myrepo"),
                branch="main",
                depth=1,
            )

    @patch("repo_upgrader.git.github.Github")
    @patch.dict("os.environ", {"GITHUB_TOKEN": "test-token"})
    def test_create_pr(self, mock_gh_cls):
        mock_gh = MagicMock()
        mock_gh_cls.return_value = mock_gh
        mock_repo = MagicMock()
        mock_gh.get_repo.return_value = mock_repo
        mock_repo.default_branch = "main"

        mock_ref = MagicMock()
        mock_ref.object.sha = "abc123"
        mock_repo.get_git_ref.side_effect = [
            mock_ref,  # get default branch ref
            Exception("not found"),  # PR branch doesn't exist
        ]

        mock_pr = MagicMock()
        mock_pr.html_url = "https://github.com/owner/repo/pull/1"
        mock_repo.create_pull.return_value = mock_pr
        mock_repo.get_contents.side_effect = Exception("not found")

        platform = GitHubPlatform()
        url = platform.create_pr(
            repo_url="https://github.com/owner/repo",
            branch="main",
            title="Test PR",
            body="Test body",
            file_path="reports/report.md",
            file_content="# Report",
        )

        assert url == "https://github.com/owner/repo/pull/1"
        mock_repo.create_pull.assert_called_once()

    def test_create_pr_no_token(self):
        platform = GitHubPlatform()
        with patch.dict("os.environ", {}, clear=True):
            with pytest.raises(RuntimeError, match="GITHUB_TOKEN"):
                platform.create_pr(
                    "https://github.com/owner/repo",
                    "main",
                    "title",
                    "body",
                    "path",
                    "content",
                )
