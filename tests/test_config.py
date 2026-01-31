import json
import tempfile
from pathlib import Path

import pytest

from repo_upgrader.config import load_config


def _write_config(data: dict) -> Path:
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
    json.dump(data, f)
    f.close()
    return Path(f.name)


def test_load_valid_config():
    path = _write_config(
        {
            "repositories": [
                {"url": "https://github.com/owner/repo", "branch": "develop"},
                {"url": "https://github.com/owner/repo2"},
            ],
            "output_dir": "./custom-reports",
        }
    )
    cfg = load_config(path)
    assert len(cfg.repositories) == 2
    assert cfg.repositories[0].url == "https://github.com/owner/repo"
    assert cfg.repositories[0].branch == "develop"
    assert cfg.repositories[1].branch == "main"
    assert cfg.output_dir == "./custom-reports"


def test_load_config_defaults():
    path = _write_config({"repositories": [{"url": "https://github.com/a/b"}]})
    cfg = load_config(path)
    assert cfg.output_dir == "./reports"
    assert cfg.repositories[0].branch == "main"


def test_load_config_missing_file():
    with pytest.raises(FileNotFoundError):
        load_config("/nonexistent/config.json")


def test_load_config_invalid_json():
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
    f.write("not json")
    f.close()
    with pytest.raises(json.JSONDecodeError):
        load_config(f.name)


def test_load_config_missing_url():
    path = _write_config({"repositories": [{"branch": "main"}]})
    with pytest.raises(ValueError, match="url"):
        load_config(path)


def test_load_config_not_object():
    path = _write_config([1, 2, 3])
    with pytest.raises(ValueError, match="JSON object"):
        load_config(path)
