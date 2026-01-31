from __future__ import annotations

import logging
import os
import re
from pathlib import Path

import git as gitpython
from github import Auth, Github

logger = logging.getLogger(__name__)

from .base import BaseGitPlatform


def _parse_github_owner_repo(url: str) -> tuple[str, str]:
    """Extract owner and repo name from a GitHub URL."""
    match = re.match(r"https?://github\.com/([^/]+)/([^/.]+)", url)
    if not match:
        raise ValueError(f"Cannot parse GitHub owner/repo from URL: {url}")
    return match.group(1), match.group(2)


class GitHubPlatform(BaseGitPlatform):
    def clone_repo(self, url: str, branch: str, dest: Path) -> Path:
        """Shallow-clone a public GitHub repository.

        Tries the specified branch first, then falls back to the remote's
        default branch if that fails.
        """
        repo_dir = dest / url.rstrip("/").split("/")[-1].removesuffix(".git")
        try:
            gitpython.Repo.clone_from(url, str(repo_dir), branch=branch, depth=1)
        except gitpython.exc.GitCommandError:
            logger.debug("Branch '%s' not found, cloning default branch", branch)
            gitpython.Repo.clone_from(url, str(repo_dir), depth=1)
        return repo_dir

    def create_pr(
        self,
        repo_url: str,
        branch: str,
        title: str,
        body: str,
        file_path: str,
        file_content: str,
    ) -> str:
        """Create a PR on GitHub containing the report file."""
        token = os.environ.get("GITHUB_TOKEN")
        if not token:
            raise RuntimeError("GITHUB_TOKEN environment variable is required to create PRs")

        owner, repo_name = _parse_github_owner_repo(repo_url)

        gh = Github(auth=Auth.Token(token))
        repo = gh.get_repo(f"{owner}/{repo_name}")

        default_branch = repo.default_branch
        pr_branch = "repo-upgrader/report"

        # Get the SHA of the default branch head
        ref = repo.get_git_ref(f"heads/{default_branch}")
        sha = ref.object.sha

        # Create (or update) the PR branch
        try:
            pr_ref = repo.get_git_ref(f"heads/{pr_branch}")
            pr_ref.edit(sha=sha, force=True)
        except Exception:
            repo.create_git_ref(f"refs/heads/{pr_branch}", sha)

        # Create or update the report file on the PR branch
        try:
            existing = repo.get_contents(file_path, ref=pr_branch)
            repo.update_file(
                file_path,
                "Update dependency upgrade report",
                file_content,
                existing.sha,
                branch=pr_branch,
            )
        except Exception:
            repo.create_file(
                file_path,
                "Add dependency upgrade report",
                file_content,
                branch=pr_branch,
            )

        # Create the PR
        pr = repo.create_pull(
            title=title,
            body=body,
            head=pr_branch,
            base=default_branch,
        )

        gh.close()
        return pr.html_url
