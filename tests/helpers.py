"""Small builders shared by the new tests. Nothing here touches the network."""
import io
import tarfile
from pathlib import Path

import pytest


def write_repo(root: Path, files: dict[str, str]) -> Path:
    """Write text files under root (as bytes, so Windows never rewrites line endings)."""
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    return root


def try_symlink(link: Path, target: Path | str, is_dir: bool = False) -> None:
    """Create a symlink or skip the test (Windows needs special rights for this)."""
    try:
        link.symlink_to(target, target_is_directory=is_dir)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available for this user/platform")


def add_file(tar: tarfile.TarFile, name: str, data: bytes = b"x = 1\n") -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def add_special(tar: tarfile.TarFile, name: str, kind: bytes, linkname: str = "") -> None:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = linkname
    tar.addfile(info)


def build_tar(path: Path, add) -> Path:
    """Write a .tar.gz at `path`; `add(tar)` fills it."""
    with tarfile.open(path, mode="w:gz") as tar:
        add(tar)
    return path
