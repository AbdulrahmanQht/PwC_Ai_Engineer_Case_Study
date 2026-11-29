import os
import socket

import pytest


def test_package_imports():
    import repo_security_reviewer

    assert repo_security_reviewer is not None


def test_offline_guard_blocks_network_and_key():
    assert os.environ.get("DEEPSEEK_API_KEY") is None
    with pytest.raises(RuntimeError):
        socket.create_connection(("example.com", 80), timeout=1)


def test_example_config_loads():
    from pathlib import Path
    from repo_security_reviewer.config import load_config

    load_config(Path(__file__).parent.parent / "config.example.toml")