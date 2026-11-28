import os
import re
import stat
import subprocess
import tarfile
import tempfile
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Protocol
from urllib.parse import quote, urlparse

import httpx

from repo_security_reviewer.config import Config
from repo_security_reviewer.logging_setup import logger
from repo_security_reviewer.schemas import SkippedFile

log = logger()

MAX_WALK_FILES = 50_000  # hard stop for absurd repositories
MAX_SKIPPED_LISTED = 200  # same cap as selection.py
BINARY_SNIFF_BYTES = 8192
QUICK_GIT_TIMEOUT_SECONDS = 30
API_TIMEOUT_SECONDS = 30  # per HTTP operation in the archive fallback
SECRET_ENV_VARS = ("DEEPSEEK_API_KEY", "GITHUB_TOKEN")  # not passed to git
ARCHIVE_FALLBACK_CODES = {"GIT_NOT_FOUND", "CLONE_FAILED", "CLONE_TIMEOUT"}
PASS_THROUGH_CODES = {
    "REPO_NOT_FOUND_OR_PRIVATE",
    "REPO_TOO_LARGE",
}  # fallback cannot help
ALLOWED_ARCHIVE_HOSTS = {"codeload.github.com"}

# Skip reasons used here (selection.py has its own for what happens later)
SYMLINK = "SYMLINK"
SPECIAL_FILE = "SPECIAL_FILE"
BINARY = "BINARY"
UNREADABLE = "UNREADABLE"
UNSAFE_PATH = "UNSAFE_PATH"

_URL_RE = re.compile(
    r"https://github\.com/"
    r"(?P<owner>[A-Za-z0-9][A-Za-z0-9-]{0,38})/"
    r"(?P<repo>[A-Za-z0-9._-]{1,100}?)(?:\.git)?/?"
)

Snapshot = tuple[dict[str, str], int, list[SkippedFile], dict[str, int]]


class RepoError(Exception):
    """Carries a report error code (INVALID_URL, REPO_NOT_FOUND_OR_PRIVATE, ...)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


@dataclass
class Repository:
    url: str  # normalized https://github.com/OWNER/REPO
    commit_sha: str
    files: dict[str, str]  # path -> text, what selection.py takes as `snapshot`
    discovered: int  # every file found (use this for coverage, not len(files))
    skipped: list[SkippedFile] = field(default_factory=list)
    skipped_counts: dict[str, int] = field(default_factory=dict)
    method: str = "git_clone"  # "git_clone", "archive" or "local"


class RepoSource(Protocol):
    def fetch(self, url: str) -> Repository: ...


# ------------------------------------------------------------------------------
# URL and GitHub API
def parse_github_url(url: str) -> tuple[str, str]:
    m = _URL_RE.fullmatch(url.strip())
    if not m or set(m["repo"]) <= {"."} or m["repo"].startswith("-"):
        raise RepoError("INVALID_URL", "Expected https://github.com/OWNER/REPO")
    return m["owner"], m["repo"]


def _github_headers(token: str | None) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "repo-security-reviewer",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"  # only ever sent to api.github.com
    return headers


def preflight(owner: str, repo: str, cfg: Config, token: str | None) -> str | None:
    """Optional early checks. Returns the default branch if known.

    Network trouble here is not fatal; the clone (or the archive fallback) decides.
    """
    try:
        resp = httpx.get(
            f"https://api.github.com/repos/{owner}/{repo}",
            headers=_github_headers(token),
            timeout=cfg.limits.preflight_timeout_seconds,
        )
    except httpx.HTTPError as exc:
        log.warning("GitHub preflight skipped (%s)", type(exc).__name__)
        return None
    if resp.status_code == 404:
        raise RepoError(
            "REPO_NOT_FOUND_OR_PRIVATE", f"{owner}/{repo} not found or not public"
        )
    if resp.status_code != 200:  # rate limit, bad token, outage...
        log.warning("GitHub preflight skipped (HTTP %d)", resp.status_code)
        return None
    try:
        data = resp.json()
    except ValueError:
        log.warning("GitHub preflight skipped (response was not JSON)")
        return None
    if not isinstance(data, dict):
        log.warning("GitHub preflight skipped (unexpected response shape)")
        return None
    if data.get("private"):
        raise RepoError("REPO_NOT_FOUND_OR_PRIVATE", f"{owner}/{repo} is private")
    size_mb = (data.get("size") or 0) / 1024  # GitHub reports KB
    log.info(
        "Preflight | %s/%s size=%.1f MB default_branch=%s",
        owner,
        repo,
        size_mb,
        data.get("default_branch"),
    )
    if size_mb > cfg.limits.max_repo_size_mb:
        raise RepoError(
            "REPO_TOO_LARGE",
            f"{size_mb:.0f} MB exceeds max_repo_size_mb={cfg.limits.max_repo_size_mb} (raise it in config.toml to allow a larger download)",
        )
    branch = data.get("default_branch")
    return branch if isinstance(branch, str) and branch else None


# ------------------------------------------------------------------------------
# Snapshot builder: shared by the folder walk (git clone) and the archive reader
class _SnapshotBuilder:
    def __init__(self, cfg: Config):
        self.read_cap = (
            cfg.limits.max_file_bytes + 1
        )  # one extra byte lets selection.py see TOO_LARGE
        self.max_total = cfg.limits.max_repo_size_mb * 1024 * 1024
        self.max_repo_mb = cfg.limits.max_repo_size_mb
        self.files: dict[str, str] = {}
        self.skipped: list[SkippedFile] = []
        self.counts: dict[str, int] = {}
        self.discovered = 0
        self.total_bytes = 0

    def _skip(self, rel: str, reason: str) -> None:
        self.counts[reason] = self.counts.get(reason, 0) + 1
        if len(self.skipped) < MAX_SKIPPED_LISTED:
            self.skipped.append(SkippedFile(path=rel, reason=reason))

    def _found(self) -> None:
        self.discovered += 1
        if self.discovered > MAX_WALK_FILES:
            raise RepoError("REPO_TOO_LARGE", f"more than {MAX_WALK_FILES} files")

    def record_skipped(self, rel: str, reason: str) -> None:
        """A file we find but never read (symlink, special file, unsafe path)."""
        self._found()
        self._skip(rel, reason)

    def record_file(self, rel: str, size: int, read: Callable[[int], bytes]) -> None:
        """A regular file. `read(n)` returns at most n bytes from its start."""
        self._found()
        self.total_bytes += size
        if self.total_bytes > self.max_total:
            raise RepoError(
                "REPO_TOO_LARGE", f"contents exceed max_repo_size_mb={self.max_repo_mb}"
            )
        try:
            data = read(self.read_cap)
        except OSError:
            self._skip(rel, UNREADABLE)
            return
        if b"\x00" in data[:BINARY_SNIFF_BYTES]:
            self._skip(rel, BINARY)
            return
        self.files[rel] = data.decode("utf-8", errors="replace")

    def result(self) -> Snapshot:
        return self.files, self.discovered, self.skipped, self.counts


# ------------------------------------------------------------------------------
# Path A: shallow git clone, then read the folder (text only; nothing is executed)
def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in SECRET_ENV_VARS}
    env["GIT_TERMINAL_PROMPT"] = "0"  # never wait for a password
    env["GIT_LFS_SKIP_SMUDGE"] = "1"  # do not download LFS files
    return env


def clone(owner: str, repo: str, dest: Path, hooks_dir: Path, cfg: Config) -> None:
    hooks_dir.mkdir()  # empty folder: no hook can run during checkout
    cmd = [
        "git",
        "-c",
        f"core.hooksPath={hooks_dir}",
        "clone",
        "--depth",
        "1",
        "--no-tags",
        "--",
        f"https://github.com/{owner}/{repo}.git",
        str(dest),
    ]
    try:
        proc = subprocess.run(
            cmd,
            env=_git_env(),
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=cfg.limits.clone_timeout_seconds,
        )
    except FileNotFoundError as exc:
        raise RepoError("GIT_NOT_FOUND", "git is not installed or not on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise RepoError(
            "CLONE_TIMEOUT", f"clone exceeded {cfg.limits.clone_timeout_seconds}s"
        ) from exc
    if proc.returncode != 0:
        err = (proc.stderr or "").lower()
        if (
            "not found" in err
            or "could not read username" in err
            or "authentication failed" in err
        ):
            raise RepoError(
                "REPO_NOT_FOUND_OR_PRIVATE", f"{owner}/{repo} not found or not public"
            )
        last = (proc.stderr or "").strip().splitlines()[-1:]
        raise RepoError(
            "CLONE_FAILED",
            f"git clone failed: {last[0][:200] if last else 'unknown error'}",
        )


def head_sha(dest: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(dest), "rev-parse", "HEAD"],
            env=_git_env(),
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=QUICK_GIT_TIMEOUT_SECONDS,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise RepoError("CLONE_FAILED", "could not read the commit SHA") from exc
    sha = proc.stdout.strip()
    if proc.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha):
        raise RepoError("CLONE_FAILED", "could not read the commit SHA")
    return sha


def _read_head(path: Path, n: int) -> bytes:
    with path.open("rb") as f:
        return f.read(n)


def read_snapshot(root: Path, cfg: Config) -> Snapshot:
    b = _SnapshotBuilder(cfg)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        keep = []
        for d in sorted(dirnames):
            full = Path(dirpath) / d
            if d == ".git":
                continue
            if full.is_symlink():  # never follow a linked directory
                b.record_skipped(full.relative_to(root).as_posix(), SYMLINK)
                continue
            keep.append(d)
        dirnames[:] = keep

        for name in sorted(filenames):
            if name == ".git":
                continue
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            try:
                mode = full.lstat()
            except OSError:
                b.record_skipped(rel, UNREADABLE)
                continue
            if stat.S_ISLNK(mode.st_mode):
                b.record_skipped(rel, SYMLINK)
            elif not stat.S_ISREG(mode.st_mode):
                b.record_skipped(rel, SPECIAL_FILE)
            else:
                b.record_file(rel, mode.st_size, lambda n, p=full: _read_head(p, n))
    return b.result()


# ------------------------------------------------------------------------------
# Path B (last resort): GitHub archive. Nothing is extracted to disk.
def _check_status(
    resp: httpx.Response, ok: tuple[int, ...], owner: str, repo: str
) -> None:
    code = resp.status_code
    if code in ok:
        return
    if code == 404:
        raise RepoError(
            "REPO_NOT_FOUND_OR_PRIVATE", f"{owner}/{repo} not found or not public"
        )
    if code == 401:
        raise RepoError(
            "ARCHIVE_FAILED", "GitHub rejected the token (HTTP 401); check GITHUB_TOKEN"
        )
    if code in (403, 429):
        raise RepoError(
            "ARCHIVE_FAILED",
            f"GitHub API refused the request (HTTP {code}, probably the rate limit); "
            "set GITHUB_TOKEN to raise it",
        )
    raise RepoError("ARCHIVE_FAILED", f"GitHub API returned HTTP {code}")


def _json_dict(resp: httpx.Response) -> dict:
    try:
        data = resp.json()
    except ValueError as exc:
        raise RepoError("ARCHIVE_FAILED", "GitHub API response was not JSON") from exc
    if not isinstance(data, dict):
        raise RepoError("ARCHIVE_FAILED", "GitHub API response had an unexpected shape")
    return data


def _download(location: str, dest: Path, cfg: Config, deadline: float) -> None:
    cap = cfg.limits.max_repo_size_mb * 1024 * 1024
    size = 0
    # No Authorization header here: this is the signed download host, not api.github.com.
    with httpx.stream(
        "GET",
        location,
        headers={"User-Agent": "repo-security-reviewer"},
        timeout=httpx.Timeout(API_TIMEOUT_SECONDS),
        follow_redirects=False,
    ) as resp:
        if resp.status_code != 200:
            raise RepoError(
                "ARCHIVE_FAILED", f"archive host returned HTTP {resp.status_code}"
            )
        with dest.open("wb") as f:
            for part in resp.iter_raw():  # raw bytes: tarfile does the decompression
                size += len(part)
                if size > cap:
                    raise RepoError(
                        "REPO_TOO_LARGE",
                        f"archive exceeds max_repo_size_mb={cfg.limits.max_repo_size_mb}",
                    )
                if time.monotonic() > deadline:
                    raise RepoError("ARCHIVE_FAILED", "archive download timed out")
                f.write(part)


def _read_member(tar: tarfile.TarFile, member: tarfile.TarInfo, n: int) -> bytes:
    f = tar.extractfile(member)
    if f is None:
        return b""
    with f:
        return f.read(n)


def read_archive(archive: Path, cfg: Config, deadline: float) -> Snapshot:
    """Read a (gzipped) tarball member by member into memory. Never writes repository files to disk."""
    b = _SnapshotBuilder(cfg)
    try:
        with tarfile.open(archive, mode="r:*") as tar:
            for member in tar:
                if time.monotonic() > deadline:
                    raise RepoError("ARCHIVE_FAILED", "archive processing timed out")
                name = member.name
                parts = PurePosixPath(name).parts
                if name.startswith("/") or ".." in parts or "\\" in name:
                    b.record_skipped(name, UNSAFE_PATH)
                    continue
                if len(parts) < 2 or member.isdir():
                    continue  # the top-level folder itself, or a directory entry
                rel = "/".join(parts[1:])  # drop GitHub's OWNER-REPO-SHA/ prefix
                if member.issym() or member.islnk():
                    b.record_skipped(rel, SYMLINK)
                elif not member.isreg():
                    b.record_skipped(rel, SPECIAL_FILE)
                else:
                    b.record_file(
                        rel, member.size, lambda n, m=member: _read_member(tar, m, n)
                    )
    except (tarfile.TarError, EOFError, OSError, zlib.error) as exc:
        raise RepoError(
            "ARCHIVE_FAILED", f"could not read the archive: {type(exc).__name__}"
        ) from exc
    return b.result()


def fetch_archive(
    owner: str, repo: str, cfg: Config, token: str | None, default_branch: str | None
) -> tuple[str, Snapshot]:
    """Pin the default branch's commit SHA through the API, then download the archive at that SHA."""
    deadline = time.monotonic() + cfg.limits.clone_timeout_seconds
    headers = _github_headers(token)
    timeout = httpx.Timeout(API_TIMEOUT_SECONDS)
    api = f"https://api.github.com/repos/{owner}/{repo}"
    try:
        if not default_branch:  # the preflight was skipped or failed
            resp = httpx.get(api, headers=headers, timeout=timeout)
            _check_status(resp, (200,), owner, repo)
            branch = _json_dict(resp).get("default_branch")
            if not isinstance(branch, str) or not branch:
                raise RepoError(
                    "ARCHIVE_FAILED", "could not determine the default branch"
                )
            default_branch = branch

        resp = httpx.get(
            f"{api}/commits/{quote(default_branch, safe='/')}",
            headers=headers,
            timeout=timeout,
        )
        _check_status(resp, (200,), owner, repo)
        sha = _json_dict(resp).get("sha", "")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise RepoError(
                "ARCHIVE_FAILED", "could not read the commit SHA from the GitHub API"
            )

        # Do not follow the redirect automatically: check where it points first.
        resp = httpx.get(
            f"{api}/tarball/{sha}",
            headers=headers,
            timeout=timeout,
            follow_redirects=False,
        )
        _check_status(resp, (301, 302, 307), owner, repo)
        location = resp.headers.get("location", "")
        parsed = urlparse(location)
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_ARCHIVE_HOSTS:
            raise RepoError(
                "ARCHIVE_FAILED", f"unexpected archive host: {parsed.hostname!r}"
            )

        with tempfile.TemporaryDirectory(
            prefix="repo-archive-", ignore_cleanup_errors=True
        ) as tmp:
            path = Path(tmp) / "repo.tar.gz"
            _download(location, path, cfg, deadline)
            snapshot = read_archive(path, cfg, deadline)
    except httpx.HTTPError as exc:
        raise RepoError(
            "ARCHIVE_FAILED", f"archive download failed: {type(exc).__name__}"
        ) from exc
    return sha, snapshot


# ------------------------------------------------------------------------------
# Sources the pipeline can use
class GitHubSource:
    def __init__(self, cfg: Config, token: str | None = None):
        self.cfg, self.token = cfg, token

    def _via_git(self, owner: str, repo: str) -> tuple[str, Snapshot]:
        with tempfile.TemporaryDirectory(
            prefix="repo-review-", ignore_cleanup_errors=True
        ) as tmp:
            dest = Path(tmp) / "repo"
            clone(owner, repo, dest, Path(tmp) / "no-hooks", self.cfg)
            sha = head_sha(dest)
            return sha, read_snapshot(
                dest, self.cfg
            )  # read fully before the folder is deleted

    def fetch(self, url: str) -> Repository:
        owner, repo = parse_github_url(url)
        default_branch = preflight(owner, repo, self.cfg, self.token)
        method = "git_clone"
        try:
            sha, snapshot = self._via_git(owner, repo)
        except RepoError as git_err:
            if git_err.code not in ARCHIVE_FALLBACK_CODES:
                raise
            log.warning(
                "git clone failed (%s: %s); trying archive download",
                git_err.code,
                git_err.message,
            )
            try:
                sha, snapshot = fetch_archive(
                    owner, repo, self.cfg, self.token, default_branch
                )
            except RepoError as archive_err:
                if archive_err.code in PASS_THROUGH_CODES:
                    raise
                raise RepoError(
                    "CLONE_AND_ARCHIVE_FAILED",
                    f"git clone: {git_err.message}; archive download: {archive_err.message}",
                ) from archive_err
            method = "archive"

        files, discovered, skipped, counts = snapshot
        log.info(
            "Snapshot | %s/%s via=%s sha=%s discovered=%d read=%d skipped=%s",
            owner,
            repo,
            method,
            sha[:12],
            discovered,
            len(files),
            counts,
        )
        return Repository(
            f"https://github.com/{owner}/{repo}",
            sha,
            files,
            discovered,
            skipped,
            counts,
            method,
        )


class LocalDirSource:
    """For tests and offline demos: reads a folder instead of cloning."""

    def __init__(self, path: Path | str, cfg: Config, sha: str = "local-fixture"):
        self.path, self.cfg, self.sha = Path(path), cfg, sha

    def fetch(self, url: str) -> Repository:
        files, discovered, skipped, counts = read_snapshot(self.path, self.cfg)
        return Repository(url, self.sha, files, discovered, skipped, counts, "local")