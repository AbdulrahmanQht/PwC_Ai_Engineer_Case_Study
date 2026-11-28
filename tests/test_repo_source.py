"""URL validation, binary/symlink handling, archive traversal and the archive fallback."""
import io
import os
import subprocess
import tarfile
import time
from types import SimpleNamespace

import httpx
import pytest

from repo_security_reviewer import repo_source as rs
from repo_security_reviewer.pipeline import run_review
from repo_security_reviewer.repo_source import (
    GitHubSource,
    LocalDirSource,
    RepoError,
    parse_github_url,
    read_archive,
    read_snapshot,
)
from repo_security_reviewer.schemas import Status
from repo_security_reviewer.selection import TOO_LARGE, select_and_chunk
from tests.fakes import FakeLLM
from tests.helpers import add_file, add_special, build_tar, try_symlink, write_repo

SHA = "a" * 40


# ------------------------------------------------------------------------------
# URL validation
@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://github.com/octocat/Hello-World", ("octocat", "Hello-World")),
        ("https://github.com/octocat/Hello-World/", ("octocat", "Hello-World")),
        ("https://github.com/octocat/Hello-World.git", ("octocat", "Hello-World")),
        ("  https://github.com/octocat/Hello-World \n", ("octocat", "Hello-World")),
        ("https://github.com/o/r.with_dots-and_underscores", ("o", "r.with_dots-and_underscores")),
        ("https://github.com/" + "a" * 39 + "/repo", ("a" * 39, "repo")),
        ("https://github.com/o/" + "r" * 100, ("o", "r" * 100)),
    ],
)
def test_valid_github_urls_are_parsed(url, expected):
    assert parse_github_url(url) == expected


INVALID_URLS = [
    "",
    "   ",
    "github.com/o/r",
    "http://github.com/o/r",
    "git@github.com:o/r.git",
    "ssh://git@github.com/o/r",
    "git://github.com/o/r",
    "file:///etc/passwd",
    "/etc/passwd",
    "https://gitlab.com/o/r",
    "https://github.com.evil.com/o/r",
    "https://evil.com/github.com/o/r",
    "https://user:pass@github.com/o/r",
    "https://github.com@evil.com/o/r",
    "https://github.com:443/o/r",
    "https://github.com/o",
    "https://github.com/o/",
    "https://github.com//r",
    "https://github.com/o/r/tree/main",
    "https://github.com/o/r/issues",
    "https://github.com/o/r?tab=readme",
    "https://github.com/o/r#readme",
    "https://github.com/-o/r",
    "https://github.com/_o/r",
    "https://github.com/" + "a" * 40 + "/r",
    "https://github.com/o/..",
    "https://github.com/o/.",
    "https://github.com/o/-r",
    "https://github.com/o/--upload-pack=evil",
    "https://github.com/o/r r",
    "https://github.com/o/r\n--upload-pack=evil",
    "https://github.com/o/r;rm -rf /",
    "https://github.com/o/r$(id)",
    "https://github.com/o/r%2F..",
    "https://github.com/o/" + "r" * 101,
    "https://github.com/\u03bf/r",  # Greek omicron, not an ASCII "o"
]


@pytest.mark.parametrize("url", INVALID_URLS)
def test_invalid_urls_are_rejected(url):
    with pytest.raises(RepoError) as exc:
        parse_github_url(url)
    assert exc.value.code == "INVALID_URL"


@pytest.mark.parametrize(
    "url", ["", "git@github.com:o/r.git", "https://evil.com/o/r", "https://github.com/o/--upload-pack=x"]
)
def test_invalid_url_never_reaches_network_or_git(cfg, monkeypatch, url):
    def forbidden(*args, **kwargs):
        raise AssertionError("network or subprocess used before the URL was validated")

    monkeypatch.setattr(rs, "preflight", forbidden)
    monkeypatch.setattr(rs, "fetch_archive", forbidden)
    monkeypatch.setattr(GitHubSource, "_via_git", forbidden)
    monkeypatch.setattr(rs.httpx, "get", forbidden)
    monkeypatch.setattr(rs.subprocess, "run", forbidden)

    with pytest.raises(RepoError) as exc:
        GitHubSource(cfg).fetch(url)
    assert exc.value.code == "INVALID_URL"


def test_invalid_url_gives_a_failed_report_without_model_calls(cfg):
    llm = FakeLLM()
    report = run_review("https://evil.example/o/r", cfg, llm, GitHubSource(cfg))
    assert report.status == Status.FAILED
    assert report.error.code == "INVALID_URL"
    assert report.repository_url == "https://evil.example/o/r"
    assert llm.calls_used == 0


# ------------------------------------------------------------------------------
# git clone command and error mapping
def test_clone_command_is_hardened(cfg, tmp_path, monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"], seen["kwargs"] = cmd, kwargs
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(rs.subprocess, "run", fake_run)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-deepseek-SECRET")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_SECRET")
    hooks = tmp_path / "hooks"

    rs.clone("octocat", "hello", tmp_path / "dest", hooks, cfg)

    cmd, kwargs = seen["cmd"], seen["kwargs"]
    url = "https://github.com/octocat/hello.git"
    assert cmd[0] == "git"
    assert "--" in cmd and cmd.index("--") < cmd.index(url)  # the URL can never be read as an option
    assert f"core.hooksPath={hooks}" in cmd
    assert hooks.is_dir() and list(hooks.iterdir()) == []  # empty hooks folder: nothing can run
    assert cmd[cmd.index("--depth") + 1] == "1"
    assert not kwargs.get("shell")
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["timeout"] == cfg.limits.clone_timeout_seconds
    assert kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert "DEEPSEEK_API_KEY" not in kwargs["env"]
    assert "GITHUB_TOKEN" not in kwargs["env"]


@pytest.mark.parametrize(
    "stderr, code",
    [
        ("fatal: repository 'https://github.com/o/r.git/' not found", "REPO_NOT_FOUND_OR_PRIVATE"),
        ("fatal: could not read Username for 'https://github.com': terminal prompts disabled", "REPO_NOT_FOUND_OR_PRIVATE"),
        ("remote: Invalid username or password.\nfatal: Authentication failed for 'https://github.com/o/r.git/'", "REPO_NOT_FOUND_OR_PRIVATE"),
        ("fatal: unable to access 'https://github.com/o/r.git/': Could not resolve host: github.com", "CLONE_FAILED"),
        ("", "CLONE_FAILED"),
    ],
)
def test_clone_failures_are_mapped_to_error_codes(cfg, tmp_path, monkeypatch, stderr, code):
    monkeypatch.setattr(
        rs.subprocess, "run", lambda cmd, **kw: SimpleNamespace(returncode=128, stdout="", stderr=stderr)
    )
    with pytest.raises(RepoError) as exc:
        rs.clone("o", "r", tmp_path / "dest", tmp_path / "hooks", cfg)
    assert exc.value.code == code


@pytest.mark.parametrize(
    "error, code",
    [
        (FileNotFoundError("git"), "GIT_NOT_FOUND"),
        (subprocess.TimeoutExpired(cmd="git", timeout=1), "CLONE_TIMEOUT"),
    ],
)
def test_clone_environment_problems_are_mapped_to_error_codes(cfg, tmp_path, monkeypatch, error, code):
    def fake_run(*args, **kwargs):
        raise error

    monkeypatch.setattr(rs.subprocess, "run", fake_run)
    with pytest.raises(RepoError) as exc:
        rs.clone("o", "r", tmp_path / "dest", tmp_path / "hooks", cfg)
    assert exc.value.code == code


@pytest.mark.parametrize("stdout", ["not-a-sha", "", "A" * 40, "a" * 39, "a" * 41, "a" * 40 + "; rm -rf /"])
def test_head_sha_rejects_anything_that_is_not_a_full_lowercase_hash(tmp_path, monkeypatch, stdout):
    monkeypatch.setattr(
        rs.subprocess, "run", lambda cmd, **kw: SimpleNamespace(returncode=0, stdout=stdout, stderr="")
    )
    with pytest.raises(RepoError) as exc:
        rs.head_sha(tmp_path)
    assert exc.value.code == "CLONE_FAILED"


@pytest.mark.parametrize("sha", ["a" * 40, "b" * 64])
def test_head_sha_accepts_sha1_and_sha256(tmp_path, monkeypatch, sha):
    monkeypatch.setattr(
        rs.subprocess, "run", lambda cmd, **kw: SimpleNamespace(returncode=0, stdout=sha + "\n", stderr="")
    )
    assert rs.head_sha(tmp_path) == sha


# ------------------------------------------------------------------------------
# Fallback triggering (GitHubSource.fetch)
class Resp:
    def __init__(self, status=200, data=None, headers=None, json_error=False):
        self.status_code, self._data, self.headers, self._json_error = status, data, headers or {}, json_error

    def json(self):
        if self._json_error:
            raise ValueError("not json")
        return self._data


SNAPSHOT = ({"app.py": "x = 1\n"}, 1, [], {})


def stub_fetch(monkeypatch, *, git, archive=None, preflight=None):
    """Replace preflight / clone / archive. Each argument is a result or an exception to raise."""
    calls = {"git": 0, "archive": 0, "archive_args": None}

    def run(value):
        if isinstance(value, Exception):
            raise value
        return value

    def fake_preflight(*args, **kwargs):
        return run(preflight)

    def fake_git(self, owner, repo):
        calls["git"] += 1
        return run(git)

    def fake_archive(owner, repo, cfg, token, branch):
        calls["archive"] += 1
        calls["archive_args"] = (owner, repo, token, branch)
        return run(archive)

    monkeypatch.setattr(rs, "preflight", fake_preflight)
    monkeypatch.setattr(GitHubSource, "_via_git", fake_git)
    monkeypatch.setattr(rs, "fetch_archive", fake_archive)
    return calls


URL = "https://github.com/octocat/hello.git"


def test_successful_clone_does_not_use_the_archive(cfg, monkeypatch):
    calls = stub_fetch(monkeypatch, git=("b" * 40, SNAPSHOT), archive=AssertionError("unused"))
    repo = GitHubSource(cfg).fetch(URL)
    assert (calls["git"], calls["archive"]) == (1, 0)
    assert repo.method == "git_clone"
    assert repo.url == "https://github.com/octocat/hello"
    assert repo.commit_sha == "b" * 40 and repo.files == {"app.py": "x = 1\n"}


@pytest.mark.parametrize("code", ["GIT_NOT_FOUND", "CLONE_FAILED", "CLONE_TIMEOUT"])
def test_clone_problems_trigger_the_archive_fallback(cfg, monkeypatch, code):
    calls = stub_fetch(
        monkeypatch,
        git=RepoError(code, "clone broke"),
        archive=(SHA, SNAPSHOT),
        preflight="trunk",
    )
    repo = GitHubSource(cfg, token="ghp_tok").fetch(URL)
    assert calls["archive"] == 1
    assert calls["archive_args"] == ("octocat", "hello", "ghp_tok", "trunk")  # branch from preflight is reused
    assert repo.method == "archive" and repo.commit_sha == SHA


@pytest.mark.parametrize(
    "code", ["REPO_NOT_FOUND_OR_PRIVATE", "REPO_TOO_LARGE", "INVALID_URL", "SOMETHING_ELSE"]
)
def test_other_clone_errors_do_not_trigger_the_fallback(cfg, monkeypatch, code):
    calls = stub_fetch(monkeypatch, git=RepoError(code, "nope"), archive=(SHA, SNAPSHOT))
    with pytest.raises(RepoError) as exc:
        GitHubSource(cfg).fetch(URL)
    assert exc.value.code == code
    assert calls["archive"] == 0


@pytest.mark.parametrize("code", ["REPO_NOT_FOUND_OR_PRIVATE", "REPO_TOO_LARGE"])
def test_archive_errors_that_the_fallback_cannot_fix_pass_through(cfg, monkeypatch, code):
    stub_fetch(monkeypatch, git=RepoError("CLONE_FAILED", "x"), archive=RepoError(code, "archive says no"))
    with pytest.raises(RepoError) as exc:
        GitHubSource(cfg).fetch(URL)
    assert exc.value.code == code


def test_when_clone_and_archive_both_fail_the_error_names_both(cfg, monkeypatch):
    stub_fetch(
        monkeypatch,
        git=RepoError("GIT_NOT_FOUND", "git is not installed"),
        archive=RepoError("ARCHIVE_FAILED", "rate limited"),
    )
    with pytest.raises(RepoError) as exc:
        GitHubSource(cfg).fetch(URL)
    assert exc.value.code == "CLONE_AND_ARCHIVE_FAILED"
    assert "git is not installed" in exc.value.message and "rate limited" in exc.value.message


@pytest.mark.parametrize("error", [RepoError("REPO_NOT_FOUND_OR_PRIVATE", "gone"), RepoError("REPO_TOO_LARGE", "big")])
def test_preflight_errors_stop_before_clone_or_archive(cfg, monkeypatch, error):
    calls = stub_fetch(monkeypatch, git=("b" * 40, SNAPSHOT), archive=(SHA, SNAPSHOT), preflight=error)
    with pytest.raises(RepoError) as exc:
        GitHubSource(cfg).fetch(URL)
    assert exc.value.code == error.code
    assert (calls["git"], calls["archive"]) == (0, 0)


def test_archive_fallback_is_disclosed_in_the_report(cfg, tmp_path):
    repo_dir = write_repo(tmp_path, {"app.py": "value = 1\n"})

    class ArchiveSource:
        def fetch(self, url):
            repo = LocalDirSource(repo_dir, cfg).fetch(url)
            repo.method = "archive"
            return repo

    llm = FakeLLM(investigator=[{"candidates": []}])
    report = run_review("local://x", cfg, llm, ArchiveSource())
    assert report.status == Status.COMPLETED
    assert any("GitHub archive" in line for line in report.limitations)


# ------------------------------------------------------------------------------
# Preflight (real function, HTTP faked)
def patch_get(monkeypatch, step, seen=None):
    def fake_get(url, **kwargs):
        if seen is not None:
            seen.append((url, kwargs))
        if isinstance(step, Exception):
            raise step
        return step

    monkeypatch.setattr(rs.httpx, "get", fake_get)


def test_preflight_404_and_private_are_not_found_errors(cfg, monkeypatch):
    patch_get(monkeypatch, Resp(404))
    with pytest.raises(RepoError) as exc:
        rs.preflight("o", "r", cfg, None)
    assert exc.value.code == "REPO_NOT_FOUND_OR_PRIVATE"

    patch_get(monkeypatch, Resp(200, {"private": True}))
    with pytest.raises(RepoError) as exc:
        rs.preflight("o", "r", cfg, None)
    assert exc.value.code == "REPO_NOT_FOUND_OR_PRIVATE"


def test_preflight_rejects_repos_over_the_size_limit(cfg, monkeypatch):
    patch_get(monkeypatch, Resp(200, {"private": False, "size": (cfg.limits.max_repo_size_mb + 1) * 1024}))
    with pytest.raises(RepoError) as exc:
        rs.preflight("o", "r", cfg, None)
    assert exc.value.code == "REPO_TOO_LARGE"


def test_preflight_returns_the_default_branch(cfg, monkeypatch):
    patch_get(monkeypatch, Resp(200, {"private": False, "size": 10, "default_branch": "trunk"}))
    assert rs.preflight("o", "r", cfg, None) == "trunk"


@pytest.mark.parametrize(
    "step",
    [Resp(403), Resp(429), Resp(500), Resp(200, json_error=True), Resp(200, ["not", "a", "dict"]), httpx.ConnectError("down")],
)
def test_preflight_trouble_is_not_fatal(cfg, monkeypatch, step):
    patch_get(monkeypatch, step)
    assert rs.preflight("o", "r", cfg, None) is None


def test_token_is_sent_to_the_api_only_when_set(cfg, monkeypatch):
    seen = []
    patch_get(monkeypatch, Resp(200, {"private": False, "size": 1, "default_branch": "main"}), seen)
    rs.preflight("o", "r", cfg, None)
    rs.preflight("o", "r", cfg, "ghp_tok")
    assert seen[0][0].startswith("https://api.github.com/")
    assert "Authorization" not in seen[0][1]["headers"]
    assert seen[1][1]["headers"]["Authorization"] == "Bearer ghp_tok"


# ------------------------------------------------------------------------------
# Archive download (fetch_archive) with HTTP faked
def tar_gz(members: dict[str, bytes], prefix: str = "octocat-hello-abc1234") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            add_file(tar, f"{prefix}/{name}", data)
    return buf.getvalue()


def install_http(monkeypatch, get_steps, stream_chunks=(), stream_status=200):
    gets, streams = [], []
    queue = list(get_steps)

    def fake_get(url, **kwargs):
        gets.append((url, kwargs))
        step = queue.pop(0)
        if isinstance(step, Exception):
            raise step
        return step

    class FakeStream:
        def __init__(self):
            self.status_code = stream_status

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def iter_raw(self):
            yield from stream_chunks

    def fake_stream(method, url, **kwargs):
        streams.append((method, url, kwargs))
        return FakeStream()

    monkeypatch.setattr(rs.httpx, "get", fake_get)
    monkeypatch.setattr(rs.httpx, "stream", fake_stream)
    return gets, streams


GOOD_LOCATION = f"https://codeload.github.com/octocat/hello/legacy.tar.gz/{SHA}"


def test_archive_is_pinned_to_the_commit_and_token_never_reaches_the_download_host(cfg, monkeypatch):
    data = tar_gz({"app/main.py": b"print('hi')\n"})
    gets, streams = install_http(
        monkeypatch,
        [Resp(200, {"sha": SHA}), Resp(302, headers={"location": GOOD_LOCATION})],
        stream_chunks=[data],
    )

    sha, (files, discovered, skipped, counts) = rs.fetch_archive("octocat", "hello", cfg, "ghp_tok", "main")

    assert sha == SHA
    assert files == {"app/main.py": "print('hi')\n"} and discovered == 1 and counts == {}
    assert [u for u, _ in gets] == [
        "https://api.github.com/repos/octocat/hello/commits/main",
        f"https://api.github.com/repos/octocat/hello/tarball/{SHA}",
    ]
    assert all(kw["headers"]["Authorization"] == "Bearer ghp_tok" for _, kw in gets)
    assert gets[1][1]["follow_redirects"] is False  # the redirect target is checked before use
    method, url, kwargs = streams[0]
    assert url == GOOD_LOCATION and kwargs["follow_redirects"] is False
    assert "Authorization" not in kwargs["headers"]
    assert "ghp_tok" not in repr(kwargs)


def test_default_branch_is_looked_up_and_url_quoted_when_preflight_gave_none(cfg, monkeypatch):
    gets, _ = install_http(
        monkeypatch,
        [
            Resp(200, {"default_branch": "release/1.0 beta"}),
            Resp(200, {"sha": SHA}),
            Resp(302, headers={"location": GOOD_LOCATION}),
        ],
        stream_chunks=[tar_gz({"a.py": b"x = 1\n"})],
    )
    rs.fetch_archive("octocat", "hello", cfg, None, None)
    assert gets[1][0].endswith("/commits/release/1.0%20beta")


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.example/x.tar.gz",
        "http://codeload.github.com/x.tar.gz",
        "https://codeload.github.com.evil.com/x.tar.gz",
        "https://codeload.github.com@evil.com/x.tar.gz",
        "//codeload.github.com/x.tar.gz",
        "file:///etc/passwd",
        "",
    ],
)
def test_redirects_to_other_hosts_are_refused_before_downloading(cfg, monkeypatch, location):
    _, streams = install_http(
        monkeypatch, [Resp(200, {"sha": SHA}), Resp(302, headers={"location": location})]
    )
    with pytest.raises(RepoError) as exc:
        rs.fetch_archive("o", "r", cfg, "ghp_tok", "main")
    assert exc.value.code == "ARCHIVE_FAILED" and "unexpected archive host" in exc.value.message
    assert streams == []


@pytest.mark.parametrize("body", [{"sha": "xyz"}, {"sha": "A" * 40}, {"sha": "a" * 39}, {"sha": 123}, {}])
def test_bad_commit_sha_from_the_api_is_refused(cfg, monkeypatch, body):
    install_http(monkeypatch, [Resp(200, body)])
    with pytest.raises(RepoError) as exc:
        rs.fetch_archive("o", "r", cfg, None, "main")
    assert exc.value.code == "ARCHIVE_FAILED"


@pytest.mark.parametrize(
    "status, code",
    [(404, "REPO_NOT_FOUND_OR_PRIVATE"), (401, "ARCHIVE_FAILED"), (403, "ARCHIVE_FAILED"), (429, "ARCHIVE_FAILED"), (500, "ARCHIVE_FAILED")],
)
def test_api_status_codes_are_mapped(cfg, monkeypatch, status, code):
    install_http(monkeypatch, [Resp(status)])
    with pytest.raises(RepoError) as exc:
        rs.fetch_archive("o", "r", cfg, None, "main")
    assert exc.value.code == code


def test_network_errors_become_archive_failed_without_leaking_the_token(cfg, monkeypatch):
    install_http(monkeypatch, [httpx.ConnectError("connection refused for Bearer ghp_tok")])
    with pytest.raises(RepoError) as exc:
        rs.fetch_archive("o", "r", cfg, "ghp_tok", "main")
    assert exc.value.code == "ARCHIVE_FAILED"
    assert "ghp_tok" not in exc.value.message


def test_non_json_api_reply_is_archive_failed(cfg, monkeypatch):
    install_http(monkeypatch, [Resp(200, json_error=True)])
    with pytest.raises(RepoError) as exc:
        rs.fetch_archive("o", "r", cfg, None, "main")
    assert exc.value.code == "ARCHIVE_FAILED"


def test_download_stops_at_the_size_cap(make_cfg, tmp_path, monkeypatch):
    cfg = make_cfg(limits={"max_repo_size_mb": 1})
    install_http(monkeypatch, [], stream_chunks=[b"x" * 600_000, b"x" * 600_000])
    with pytest.raises(RepoError) as exc:
        rs._download(GOOD_LOCATION, tmp_path / "a.tar.gz", cfg, time.monotonic() + 60)
    assert exc.value.code == "REPO_TOO_LARGE"


def test_download_with_bad_status_or_expired_deadline_fails(cfg, tmp_path, monkeypatch):
    install_http(monkeypatch, [], stream_status=500)
    with pytest.raises(RepoError) as exc:
        rs._download(GOOD_LOCATION, tmp_path / "a.tar.gz", cfg, time.monotonic() + 60)
    assert exc.value.code == "ARCHIVE_FAILED"

    install_http(monkeypatch, [], stream_chunks=[b"data"])
    with pytest.raises(RepoError) as exc:
        rs._download(GOOD_LOCATION, tmp_path / "b.tar.gz", cfg, time.monotonic() - 1)
    assert exc.value.code == "ARCHIVE_FAILED" and "timed out" in exc.value.message


# ------------------------------------------------------------------------------
# read_archive: traversal, links, special files, limits
def deadline() -> float:
    return time.monotonic() + 60


@pytest.mark.parametrize(
    "name",
    [
        "repo-abc/../evil.py",
        "repo-abc/sub/../../evil.py",
        "../evil.py",
        "/etc/evil.py",
        "/repo-abc/evil.py",
        "repo-abc\\..\\evil.py",
        "repo-abc/dir\\evil.py",
    ],
)
def test_traversal_member_names_are_skipped_not_read(cfg, tmp_path, name):
    archive = build_tar(
        tmp_path / "a.tar.gz",
        lambda tar: (add_file(tar, "repo-abc/ok.py", b"ok = 1\n"), add_file(tar, name, b"EVIL = 1\n")),
    )
    files, discovered, skipped, counts = read_archive(archive, cfg, deadline())

    assert files == {"ok.py": "ok = 1\n"}
    assert counts == {"UNSAFE_PATH": 1}
    assert [(s.path, s.reason) for s in skipped] == [(name, "UNSAFE_PATH")]
    assert discovered == 2
    assert not any("EVIL" in text for text in files.values())


@pytest.mark.parametrize(
    "name, rel",
    [
        ("repo-abc/..hidden.py", "..hidden.py"),
        ("repo-abc/a..b/c.py", "a..b/c.py"),
        ("repo-abc/./x.py", "x.py"),
        ("repo-abc/deep/er/y.py", "deep/er/y.py"),
    ],
)
def test_lookalike_names_without_a_real_dotdot_segment_are_kept(cfg, tmp_path, name, rel):
    archive = build_tar(tmp_path / "a.tar.gz", lambda tar: add_file(tar, name, b"v = 1\n"))
    files, _, _, counts = read_archive(archive, cfg, deadline())
    assert files == {rel: "v = 1\n"} and counts == {}


def test_links_and_special_members_are_skipped_without_reading(cfg, tmp_path):
    def add(tar):
        add_file(tar, "repo-abc/ok.py", b"ok = 1\n")
        add_special(tar, "repo-abc/", tarfile.DIRTYPE)
        add_special(tar, "repo-abc/sub/", tarfile.DIRTYPE)
        add_special(tar, "repo-abc/sym.py", tarfile.SYMTYPE, "/etc/passwd")
        add_special(tar, "repo-abc/hard.py", tarfile.LNKTYPE, "repo-abc/ok.py")
        add_special(tar, "repo-abc/fifo", tarfile.FIFOTYPE)
        add_special(tar, "repo-abc/chr", tarfile.CHRTYPE)
        add_special(tar, "repo-abc/blk", tarfile.BLKTYPE)

    files, discovered, skipped, counts = read_archive(build_tar(tmp_path / "a.tar.gz", add), cfg, deadline())

    assert files == {"ok.py": "ok = 1\n"}
    assert counts == {"SYMLINK": 2, "SPECIAL_FILE": 3}  # directories are not counted
    assert discovered == 6


def test_archive_members_are_never_written_to_disk(cfg, tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("tarfile extraction must not be used")

    monkeypatch.setattr(tarfile.TarFile, "extract", forbidden)
    monkeypatch.setattr(tarfile.TarFile, "extractall", forbidden)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    archive = build_tar(
        tmp_path / "a.tar.gz",
        lambda tar: (add_file(tar, "repo-abc/ok.py"), add_file(tar, "repo-abc/../evil.py"), add_file(tar, "/abs/evil.py")),
    )

    read_archive(archive, cfg, deadline())

    assert list(work.iterdir()) == []
    assert not (tmp_path / "evil.py").exists()


def test_binary_and_non_utf8_members(cfg, tmp_path):
    def add(tar):
        add_file(tar, "repo-abc/blob.py", b"\x00\x01\x02" * 50)
        add_file(tar, "repo-abc/latin.py", b"x = '\xff\xfe'\n")
        add_file(tar, "repo-abc/empty.py", b"")

    files, _, _, counts = read_archive(build_tar(tmp_path / "a.tar.gz", add), cfg, deadline())

    assert "blob.py" not in files and counts == {"BINARY": 1}
    assert "\ufffd" in files["latin.py"]  # decoded with replacement, never crashes
    assert files["empty.py"] == ""


def test_large_members_are_cut_just_past_the_limit_so_selection_can_flag_them(make_cfg, tmp_path):
    cfg = make_cfg(limits={"max_file_bytes": 100})

    def add(tar):
        add_file(tar, "repo-abc/exact.py", b"a" * 100)
        add_file(tar, "repo-abc/big.py", b"a" * 1000)

    files, _, _, _ = read_archive(build_tar(tmp_path / "a.tar.gz", add), cfg, deadline())

    assert len(files["exact.py"]) == 100 and len(files["big.py"]) == 101
    selection = select_and_chunk(files, cfg)
    assert selection.skipped_counts == {TOO_LARGE: 1}
    assert [s.path for c in selection.chunks for s in c.segments] == ["exact.py"]


def test_skipped_list_is_capped_but_counts_stay_exact(cfg, tmp_path):
    def add(tar):
        for i in range(250):
            add_special(tar, f"repo-abc/link{i}.py", tarfile.SYMTYPE, "/etc/passwd")

    files, discovered, skipped, counts = read_archive(build_tar(tmp_path / "a.tar.gz", add), cfg, deadline())

    assert files == {} and discovered == 250
    assert counts == {"SYMLINK": 250} and len(skipped) == rs.MAX_SKIPPED_LISTED


def test_decompression_bomb_is_stopped_by_the_size_limit(make_cfg, tmp_path):
    cfg = make_cfg(limits={"max_repo_size_mb": 1})
    archive = build_tar(tmp_path / "a.tar.gz", lambda tar: add_file(tar, "repo-abc/zeros.py", b"\x00" * (3 * 1024 * 1024)))
    assert archive.stat().st_size < 100_000  # tiny on disk, big once unpacked
    with pytest.raises(RepoError) as exc:
        read_archive(archive, cfg, deadline())
    assert exc.value.code == "REPO_TOO_LARGE"


def test_too_many_files_is_stopped(cfg, tmp_path, monkeypatch):
    monkeypatch.setattr(rs, "MAX_WALK_FILES", 3)
    archive = build_tar(tmp_path / "a.tar.gz", lambda tar: [add_file(tar, f"repo-abc/f{i}.py") for i in range(4)])
    with pytest.raises(RepoError) as exc:
        read_archive(archive, cfg, deadline())
    assert exc.value.code == "REPO_TOO_LARGE"


def test_corrupt_truncated_and_non_archive_files_fail_cleanly(cfg, tmp_path):
    good = build_tar(tmp_path / "good.tar.gz", lambda tar: [add_file(tar, f"repo-abc/f{i}.py", b"x" * 5000) for i in range(20)])
    truncated = tmp_path / "truncated.tar.gz"
    truncated.write_bytes(good.read_bytes()[: good.stat().st_size // 2])
    garbage = tmp_path / "garbage.tar.gz"
    garbage.write_bytes(b"this is not an archive at all")

    for path in (truncated, garbage):
        with pytest.raises(RepoError) as exc:
            read_archive(path, cfg, deadline())
        assert exc.value.code == "ARCHIVE_FAILED"
        assert str(tmp_path) not in exc.value.message  # no local paths in the message


def test_expired_deadline_stops_archive_processing(cfg, tmp_path):
    archive = build_tar(tmp_path / "a.tar.gz", lambda tar: add_file(tar, "repo-abc/ok.py"))
    with pytest.raises(RepoError) as exc:
        read_archive(archive, cfg, time.monotonic() - 1)
    assert exc.value.code == "ARCHIVE_FAILED" and "timed out" in exc.value.message


# ------------------------------------------------------------------------------
# read_snapshot (folder after git clone): binary, symlink, special files
def test_symlink_to_a_file_outside_the_repo_is_not_read(cfg, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"TOPSECRET = 1\n")
    root = write_repo(tmp_path / "repo", {"ok.py": "ok = 1\n"})
    try_symlink(root / "leak.py", outside / "secret.txt")

    files, discovered, skipped, counts = read_snapshot(root, cfg)

    assert files == {"ok.py": "ok = 1\n"}
    assert counts == {"SYMLINK": 1} and discovered == 2
    assert [(s.path, s.reason) for s in skipped] == [("leak.py", "SYMLINK")]
    assert not any("TOPSECRET" in text for text in files.values())


def test_symlinked_directories_are_not_followed_even_when_they_loop(cfg, tmp_path):
    outside = tmp_path / "outside"
    (outside / "pkg").mkdir(parents=True)
    (outside / "pkg" / "inner.py").write_bytes(b"INNER = 1\n")
    root = write_repo(tmp_path / "repo", {"ok.py": "ok = 1\n"})
    try_symlink(root / "linked", outside, is_dir=True)
    try_symlink(root / "loop", root, is_dir=True)

    files, discovered, _, counts = read_snapshot(root, cfg)

    assert set(files) == {"ok.py"}
    assert counts == {"SYMLINK": 2} and discovered == 3


def test_broken_symlink_is_skipped(cfg, tmp_path):
    root = write_repo(tmp_path / "repo", {"ok.py": "ok = 1\n"})
    try_symlink(root / "dangling.py", tmp_path / "does-not-exist")
    files, _, _, counts = read_snapshot(root, cfg)
    assert set(files) == {"ok.py"} and counts == {"SYMLINK": 1}


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes are not available here")
def test_special_files_are_skipped_without_being_opened(cfg, tmp_path):
    root = write_repo(tmp_path / "repo", {"ok.py": "ok = 1\n"})
    os.mkfifo(root / "pipe.py")  # opening this for reading would block forever
    files, _, _, counts = read_snapshot(root, cfg)
    assert set(files) == {"ok.py"} and counts == {"SPECIAL_FILE": 1}


def test_git_directory_and_git_file_are_ignored_and_not_counted(cfg, tmp_path):
    root = write_repo(
        tmp_path / "repo",
        {"ok.py": "ok = 1\n", ".git/config": "[core]\n", ".git/hooks/pre-commit": "#!/bin/sh\n", "sub/.git": "gitdir: ../x\n", "sub/b.py": "b = 1\n"},
    )
    files, discovered, _, counts = read_snapshot(root, cfg)
    assert set(files) == {"ok.py", "sub/b.py"} and discovered == 2 and counts == {}


def test_binary_files_are_skipped_and_text_edge_cases_are_kept(cfg, tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "blob.py").write_bytes(b"MZ\x00\x00" + b"\x01" * 100)
    (root / "latin.py").write_bytes(b"x = '\xff'\n")
    (root / "empty.py").write_bytes(b"")
    (root / "ok.py").write_bytes(b"ok = 1\n")

    files, discovered, skipped, counts = read_snapshot(root, cfg)

    assert set(files) == {"latin.py", "empty.py", "ok.py"} and discovered == 4
    assert counts == {"BINARY": 1} and [s.path for s in skipped] == ["blob.py"]
    assert "\ufffd" in files["latin.py"]


def test_unreadable_file_is_recorded_and_the_walk_continues(cfg, tmp_path, monkeypatch):
    root = write_repo(tmp_path / "repo", {"a.py": "a = 1\n", "b.py": "b = 1\n"})
    real = rs._read_head

    def flaky(path, n):
        if path.name == "a.py":
            raise PermissionError("denied")
        return real(path, n)

    monkeypatch.setattr(rs, "_read_head", flaky)
    files, _, _, counts = read_snapshot(root, cfg)
    assert set(files) == {"b.py"} and counts == {"UNREADABLE": 1}


def test_oversized_file_is_cut_one_byte_past_the_limit(make_cfg, tmp_path):
    cfg = make_cfg(limits={"max_file_bytes": 100})
    root = write_repo(tmp_path / "repo", {"exact.py": "a" * 100, "big.py": "a" * 5000})
    files, _, _, _ = read_snapshot(root, cfg)
    assert len(files["exact.py"]) == 100 and len(files["big.py"]) == 101


def test_repo_contents_over_the_size_limit_are_refused(make_cfg, tmp_path):
    cfg = make_cfg(limits={"max_repo_size_mb": 1})
    root = write_repo(tmp_path / "repo", {"a.py": "a" * 700_000, "b.py": "b" * 700_000})
    with pytest.raises(RepoError) as exc:
        read_snapshot(root, cfg)
    assert exc.value.code == "REPO_TOO_LARGE"


def test_binary_and_symlink_content_never_reaches_the_model(cfg, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"TOPSECRET_FROM_OUTSIDE = 1\n")
    root = write_repo(tmp_path / "repo", {"app.py": "value = 1\n"})
    (root / "payload.py").write_bytes(b"BINARYMARKER\x00\x00\x00")
    try_symlink(root / "link.py", outside / "secret.txt")
    llm = FakeLLM(investigator=[{"candidates": []}])

    report = run_review("local://x", cfg, llm, LocalDirSource(root, cfg))

    sent = " ".join(user for _, _, user in llm.prompts)
    assert "TOPSECRET_FROM_OUTSIDE" not in sent and "BINARYMARKER" not in sent
    assert report.status == Status.COMPLETED
    assert report.coverage.skipped_counts["SYMLINK"] == 1 and report.coverage.skipped_counts["BINARY"] == 1
    assert report.coverage.files_discovered == 3 and report.coverage.files_reviewed == 1
