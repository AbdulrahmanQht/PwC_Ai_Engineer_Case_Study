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
