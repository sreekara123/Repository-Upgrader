from __future__ import annotations

from pathlib import Path
from typing import Type

from .base import BaseScanner


class ScannerRegistry:
    """Decorator-based registry for language scanners."""

    _scanners: list[Type[BaseScanner]] = []

    @classmethod
    def register(cls, scanner_cls: Type[BaseScanner]) -> Type[BaseScanner]:
        """Register a scanner class. Use as a decorator: @ScannerRegistry.register"""
        cls._scanners.append(scanner_cls)
        return scanner_cls

    @classmethod
    def get_applicable_scanners(cls, repo_path: Path) -> list[BaseScanner]:
        """Return instantiated scanners whose detect() returns True for the given repo."""
        # Force import of all scanner modules so decorators run
        from repo_upgrader.scanner import (  # noqa: F401
            cpp_scanner,
            dotnet_scanner,
            java_scanner,
            python_scanner,
        )

        applicable = []
        for scanner_cls in cls._scanners:
            scanner = scanner_cls()
            if scanner.detect(repo_path):
                applicable.append(scanner)
        return applicable
