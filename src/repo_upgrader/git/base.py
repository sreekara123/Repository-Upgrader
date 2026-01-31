from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path


class BaseGitPlatform(ABC):
    @abstractmethod
    def clone_repo(self, url: str, branch: str, dest: Path) -> Path:
        """Clone a repository to the destination directory. Returns the repo path."""

    @abstractmethod
    def create_pr(
        self,
        repo_url: str,
        branch: str,
        title: str,
        body: str,
        file_path: str,
        file_content: str,
    ) -> str:
        """Create a PR with the given report file. Returns the PR URL."""
