import copy
import socket
from pathlib import Path

import pytest

from repo_security_reviewer.config import Config

FIXTURES = Path(__file__).parent / "fixtures"

BASE_CONFIG = {
    "llm": {
        "base_url": "https://api.deepseek.test",
        "investigator_model": "test-model",
        "reviewer_model": "test-model",
        "timeout_seconds": 5,
        "max_retries": 2,
        "temperature": 0.0,
        "max_output_tokens": 4096,
        "thinking": False,
    },
    "limits": {
        "max_file_bytes": 200000,
        "max_files_considered": 5000,
        "max_chunk_chars": 60000,
        "max_total_chars": 800000,
        "max_model_calls": 40,
        "reserved_for_review": 12,
        "max_candidates_per_review_call": 5,
        "max_repo_size_mb": 300,
        "clone_timeout_seconds": 120,
        "preflight_timeout_seconds": 10,
    },
    "selection": {
        "ignore_dirs": [
            ".git", ".venv", "venv", "env", "node_modules",
            "site-packages", "__pycache__",
        ],
        "deprioritize_dirs": ["tests", "test", "docs", "examples"],
        "review_config_files": True,
        "config_file_patterns": [
            ".env*", "*.ini", "*.cfg", "*.toml",
            "*.yaml", "*.yml", "*.json",
        ],
        "config_exclude_names": ["package-lock.json"],
    },
    "evidence": {
        "max_line_span": 30,
        "max_quote_chars": 600,
        "min_quote_chars": 6,
    },
    "languages": {
        "python": {
            "extensions": [".py"],
            "categories": [
                "hardcoded-secret", "command-injection", "sql-injection",
                "code-injection", "unsafe-deserialization", "path-traversal",
                "ssrf", "insecure-crypto", "tls-verification-disabled",
                "debug-mode-enabled", "xss", "insecure-config",
            ],
            "prompt_hints": "test hints",
        }
    },
}


def build_config(**section_overrides: dict) -> Config:
    """Override individual keys inside configuration sections."""
    data = copy.deepcopy(BASE_CONFIG)
    for section, values in section_overrides.items():
        data[section].update(values)
    return Config.model_validate(data)


@pytest.fixture(autouse=True)
def offline_guard(monkeypatch):
    """Block real API calls and network access during tests."""
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(
        "repo_security_reviewer.config.load_dotenv",
        lambda *a, **k: False,
    )

    def blocked(*args, **kwargs):
        raise RuntimeError("Network access is blocked in tests")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    """Disable retry backoff during tests."""
    monkeypatch.setattr(
        "repo_security_reviewer.llm_client.time.sleep",
        lambda seconds: None,
    )


@pytest.fixture
def make_cfg():
    return build_config


@pytest.fixture
def cfg() -> Config:
    return build_config()


def _fixture_dir(name: str) -> Path:
    path = FIXTURES / name
    assert path.is_dir(), f"missing fixture folder: {path}"
    return path


@pytest.fixture
def vulnerable_repo() -> Path:
    return _fixture_dir("vulnerable_repo")


@pytest.fixture
def clean_repo() -> Path:
    return _fixture_dir("clean_repo")


@pytest.fixture
def unsupported_repo() -> Path:
    return _fixture_dir("unsupported_repo")


@pytest.fixture
def mixed_repo() -> Path:
    return _fixture_dir("mixed_repo")
