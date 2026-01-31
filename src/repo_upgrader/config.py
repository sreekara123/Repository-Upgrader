from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class RepoConfig:
    url: str
    branch: str = "main"


@dataclass
class Config:
    repositories: list[RepoConfig] = field(default_factory=list)
    output_dir: str = "./reports"


def load_config(path: str | Path) -> Config:
    """Load and validate a JSON config file."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")

    with open(path) as f:
        data = json.load(f)

    if not isinstance(data, dict):
        raise ValueError("Config must be a JSON object")

    repos = []
    for entry in data.get("repositories", []):
        if not isinstance(entry, dict) or "url" not in entry:
            raise ValueError("Each repository entry must have a 'url' field")
        repos.append(RepoConfig(url=entry["url"], branch=entry.get("branch", "main")))

    return Config(
        repositories=repos,
        output_dir=data.get("output_dir", "./reports"),
    )
