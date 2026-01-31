from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from repo_upgrader.models import Dependency, PatternMatch


class BaseScanner(ABC):
    """Abstract base class for language-specific scanners."""

    @property
    @abstractmethod
    def language(self) -> str:
        """The language this scanner handles (e.g. 'Python', 'Java')."""

    @abstractmethod
    def detect(self, repo_path: Path) -> bool:
        """Return True if this repo contains files for this language."""

    @abstractmethod
    def scan_dependencies(self, repo_path: Path) -> list[Dependency]:
        """Extract dependencies and their versions from the repo."""

    @abstractmethod
    def scan_patterns(self, repo_path: Path) -> list[PatternMatch]:
        """Find insecure code patterns in the repo."""
