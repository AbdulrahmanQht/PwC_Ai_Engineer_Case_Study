"""Credentials and repository secrets must not leak into logs or the report."""
import json
import logging

import pytest

from repo_security_reviewer.llm_client import DeepSeekClient, LLMMalformedOutput
from repo_security_reviewer.pipeline import run_review
from repo_security_reviewer.repo_source import LocalDirSource
from repo_security_reviewer.schemas import RawCandidates, Status
from tests.fakes import FakeLLM, FakeOpenAI, candidate, confirmed, connection_error, find_evidence, ok, rejected, status_error
from tests.helpers import write_repo

TOOL_KEY = "sk-deepseek-TOOLKEY-abcdef123456"  # this tool's own credentials
GITHUB_TOKEN = "ghp_TOOLTOKEN1234567890abcdef"
REPO_SECRET = "sk-live-9f8e7d6c5b4a3210REPOSECRET"  # a secret that sits inside the reviewed repo

SETTINGS = f'DEBUG = True\nSTRIPE_KEY = "{REPO_SECRET}"\nALLOWED_HOSTS = ["*"]\n'


@pytest.fixture
def secret_repo(tmp_path):
    return write_repo(tmp_path, {"config/settings.py": SETTINGS})


@pytest.fixture
def capture(caplog):
    caplog.set_level(logging.DEBUG)
    return caplog


def review(cfg, repo_dir, llm):
    return run_review("local://test", cfg, llm, LocalDirSource(repo_dir, cfg))


def secret_candidate(repo):
    return candidate(
        find_evidence(repo, "config/settings.py", f'STRIPE_KEY = "{REPO_SECRET}"'),
        category="hardcoded-secret",
        title="Hardcoded payment key",
    )


# ------------------------------------------------------------------------------
# This tool's own credentials
def test_api_key_and_token_never_appear_in_logs_or_report(cfg, secret_repo, capture, monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", TOOL_KEY)
    monkeypatch.setenv("GITHUB_TOKEN", GITHUB_TOKEN)
    fake = FakeOpenAI(
        [
            ok(json.dumps({"candidates": [secret_candidate(secret_repo)]})),
            ok(json.dumps({"verdicts": [confirmed("c1-0")]})),
        ]
    )
    llm = DeepSeekClient(cfg.llm, cfg.limits, TOOL_KEY, client=fake)

    report = review(cfg, secret_repo, llm)

    assert report.status == Status.COMPLETED and len(report.findings) == 1
    dump = report.model_dump_json()
    for secret in (TOOL_KEY, GITHUB_TOKEN):
        assert secret not in dump
        assert secret not in capture.text
        assert secret not in json.dumps(fake.requests, default=str)  # nothing in the request bodies either


@pytest.mark.parametrize("code", [401, 402, 403])
def test_auth_failure_report_and_logs_do_not_echo_the_key(cfg, secret_repo, capture, code):
    fake = FakeOpenAI([status_error(code)])
    llm = DeepSeekClient(cfg.llm, cfg.limits, TOOL_KEY, client=fake)

    report = review(cfg, secret_repo, llm)

    assert report.status == Status.FAILED and report.error.code == "AUTH_FAILED"
    assert TOOL_KEY not in report.model_dump_json()
    assert TOOL_KEY not in capture.text


def test_internal_errors_hide_details_from_the_report(cfg, capture):
    class ExplodingSource:
        def fetch(self, url):
            raise RuntimeError(f"boom with {TOOL_KEY}")

    report = run_review("local://x", cfg, FakeLLM(), ExplodingSource())

    assert report.status == Status.FAILED and report.error.code == "INTERNAL_ERROR"
    assert TOOL_KEY not in report.model_dump_json() and "boom" not in report.error.message


def test_malformed_model_output_is_not_logged_or_put_in_errors(cfg, capture):
    leaked = f"here is your key {REPO_SECRET} {{"
    fake = FakeOpenAI([ok(leaked), ok(leaked)])
    llm = DeepSeekClient(cfg.llm, cfg.limits, TOOL_KEY, client=fake)

    with pytest.raises(LLMMalformedOutput) as exc:
        llm.complete_json(agent="investigator", model="m", system="s", user="u", schema=RawCandidates)

    assert REPO_SECRET not in str(exc.value)
    assert REPO_SECRET not in capture.text and TOOL_KEY not in capture.text


def test_connection_errors_do_not_log_the_key(cfg, capture):
    fake = FakeOpenAI([connection_error() for _ in range(3)])
    llm = DeepSeekClient(cfg.llm, cfg.limits, TOOL_KEY, client=fake)
    with pytest.raises(Exception):
        llm.complete_json(agent="investigator", model="m", system="s", user="u", schema=RawCandidates)
    assert TOOL_KEY not in capture.text


# ------------------------------------------------------------------------------
# Secrets that sit inside the reviewed repository
def test_repo_secret_is_not_logged_on_any_path(cfg, secret_repo, capture):
    good = secret_candidate(secret_repo)
    wrong_lines = {**good, "line_start": 1, "line_end": 1, "title": "wrong range"}  # validator rejects, quote has the secret
    llm = FakeLLM(
        investigator=[{"candidates": [good, wrong_lines]}],
        reviewer=[{"verdicts": [confirmed("c1-0")]}],
    )

    report = review(cfg, secret_repo, llm)

    assert report.status == Status.COMPLETED and len(report.findings) == 1
    assert REPO_SECRET not in capture.text


def test_repo_secret_appears_in_the_report_only_as_the_verbatim_quote(cfg, secret_repo):
    llm = FakeLLM(
        investigator=[{"candidates": [secret_candidate(secret_repo)]}],
        reviewer=[{"verdicts": [confirmed("c1-0")]}],
    )

    report = review(cfg, secret_repo, llm)

    assert any(REPO_SECRET in f.quote for f in report.findings)  # the brief requires the exact quote
    data = report.model_dump(mode="json")
    for finding in data["findings"]:
        finding.pop("quote")
    assert REPO_SECRET not in json.dumps(data)  # nowhere else: not in coverage, limitations, reasons...
    assert any("secret" in line.lower() and "sensitive" in line.lower() for line in report.limitations)


def test_report_says_nothing_secret_when_the_candidate_is_rejected(cfg, secret_repo):
    llm = FakeLLM(
        investigator=[{"candidates": [secret_candidate(secret_repo)]}],
        reviewer=[{"verdicts": [rejected("c1-0", "Looks like a documented example value.")]}],
    )
    report = review(cfg, secret_repo, llm)
    assert report.findings == [] and REPO_SECRET not in report.model_dump_json()


def test_validator_rejections_keep_the_secret_out_of_the_report(cfg, secret_repo):
    bad = {**secret_candidate(secret_repo), "quote": f'STRIPE_KEY = "{REPO_SECRET}x"'}  # not in the file
    llm = FakeLLM(investigator=[{"candidates": [bad]}])
    report = review(cfg, secret_repo, llm)
    assert report.coverage.candidates_rejected_by_validator == {"QUOTE_NOT_FOUND_IN_RANGE": 1}
    assert REPO_SECRET not in report.model_dump_json()


def test_reviewer_reject_reason_that_echoes_a_secret_is_not_logged(cfg, secret_repo, capture):
    llm = FakeLLM(
        investigator=[{"candidates": [secret_candidate(secret_repo)]}],
        reviewer=[{"verdicts": [rejected("c1-0", f"The value {REPO_SECRET} is only a placeholder.")]}],
    )
    review(cfg, secret_repo, llm)
    assert REPO_SECRET not in capture.text
