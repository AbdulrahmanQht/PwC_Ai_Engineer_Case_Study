"""Call-budget exhaustion and other limits must give `incomplete`, never a silent `completed`."""
import json

import pytest

from repo_security_reviewer.llm_client import BudgetExceeded, DeepSeekClient
from repo_security_reviewer.pipeline import run_review
from repo_security_reviewer.repo_source import LocalDirSource
from repo_security_reviewer.schemas import Report, Status
from tests.fakes import (
    FakeLLM,
    FakeOpenAI,
    answer_reviewer,
    candidate,
    confirmed,
    find_evidence,
    ok,
    timeout_error,
)
from tests.helpers import write_repo

LIMIT = "max_model_calls"


def review(cfg, repo_dir, llm):
    return run_review("local://test", cfg, llm, LocalDirSource(repo_dir, cfg))


def three_chunk_repo(tmp_path):
    """Three files of ~450 chars each; with max_chunk_chars=600 every file gets its own chunk."""
    files = {f"mod_{n}.py": "".join(f"value_{n}_{i} = {i}\n" for i in range(20)) for n in "abc"}
    return write_repo(tmp_path, files)


def reviewer_prompts(llm):
    return [user for agent, _, user in llm.prompts if agent == "reviewer"]


# ------------------------------------------------------------------------------
# Pipeline level (FakeLLM raises BudgetExceeded)
def test_budget_running_out_during_investigation_gives_incomplete(make_cfg, tmp_path):
    cfg = make_cfg(limits={"max_chunk_chars": 600})
    repo = three_chunk_repo(tmp_path)
    evidence = find_evidence(repo, "mod_a.py", "value_a_3 = 3")
    llm = FakeLLM(
        investigator=[
            {"candidates": [candidate(evidence, category="insecure-config")]},
            BudgetExceeded("investigator call budget exhausted"),
        ],
        reviewer=[answer_reviewer()],
    )

    report = review(cfg, repo, llm)

    assert report.status == Status.INCOMPLETE
    assert report.error is None and report.commit_sha
    cov = report.coverage
    assert LIMIT in cov.limits_reached
    assert (cov.chunks_planned, cov.chunks_completed, cov.chunks_failed) == (3, 1, 0)
    assert cov.files_reviewed == 1
    assert cov.skipped_counts.get("NOT_RUN_MODEL_BUDGET") == 2
    assert {s.path for s in cov.skipped_files if s.reason == "NOT_RUN_MODEL_BUDGET"} == {"mod_b.py", "mod_c.py"}
    assert f"Limit reached: {LIMIT}" in report.incomplete_reasons
    assert any("2 chunk(s) were not run" in r for r in report.incomplete_reasons)
    assert len(report.findings) == 1  # what was found before the budget ran out is kept
    assert Report.model_validate_json(report.model_dump_json()) == report


def test_investigation_stops_at_the_first_budget_error(make_cfg, tmp_path):
    cfg = make_cfg(limits={"max_chunk_chars": 600})
    llm = FakeLLM(investigator=[{"candidates": []}, BudgetExceeded("out"), AssertionError("must not be called")])
    review(cfg, three_chunk_repo(tmp_path), llm)
    assert llm.calls_used == 2  # no third attempt after the budget error


def test_budget_running_out_during_review_leaves_candidates_unreviewed(cfg, tmp_path):
    repo = write_repo(
        tmp_path,
        {name: f"def run(x):\n    return handler_{name[:3]}(x)\n" for name in ("high_file.py", "mid_file.py", "low_file.py")},
    )
    candidates = [
        candidate(find_evidence(repo, "high_file.py", "return handler_hig(x)"), severity_guess="high", title="high"),
        candidate(find_evidence(repo, "mid_file.py", "return handler_mid(x)"), severity_guess="medium", title="mid"),
        candidate(find_evidence(repo, "low_file.py", "return handler_low(x)"), severity_guess="low", title="low"),
    ]
    llm = FakeLLM(
        investigator=[{"candidates": candidates}],
        reviewer=[answer_reviewer(), BudgetExceeded("reviewer call budget exhausted")],
    )

    report = review(cfg, repo, llm)

    assert report.status == Status.INCOMPLETE
    assert [f.file_path for f in report.findings] == ["high_file.py"]  # highest severity was reviewed first
    assert report.coverage.candidates_unreviewed == 2
    assert LIMIT in report.coverage.limits_reached
    assert any("2 candidate finding(s) were not reviewed" in r for r in report.incomplete_reasons)
    prompts = reviewer_prompts(llm)
    assert len(prompts) == 2  # the failed call, then nothing: the low-severity file is not even tried
    assert "high_file.py" in prompts[0] and "mid_file.py" in prompts[1]


def test_unreviewed_candidates_never_appear_as_findings(cfg, tmp_path):
    repo = write_repo(tmp_path, {"app.py": "def run(x):\n    return eval(x)\n"})
    llm = FakeLLM(
        investigator=[{"candidates": [candidate(find_evidence(repo, "app.py", "return eval(x)"))]}],
        reviewer=[BudgetExceeded("out")],
    )
    report = review(cfg, repo, llm)
    assert report.status == Status.INCOMPLETE and report.findings == []
    assert report.coverage.candidates_found == 1 and report.coverage.candidates_unreviewed == 1


def test_max_files_considered_makes_the_review_incomplete(make_cfg, tmp_path):
    cfg = make_cfg(limits={"max_files_considered": 2})
    repo = write_repo(tmp_path, {f"mod_{n}.py": "value = 1\n" for n in "abc"})
    llm = FakeLLM(investigator=[{"candidates": []}])

    report = review(cfg, repo, llm)

    assert report.status == Status.INCOMPLETE
    assert "max_files_considered" in report.coverage.limits_reached
    assert any(s.path == "mod_c.py" and s.reason == "max_files_considered" for s in report.coverage.skipped_files)
    assert report.coverage.files_reviewable == 3 and report.coverage.files_reviewed == 2
    assert any("left out because of size limits" in r for r in report.incomplete_reasons)


def test_max_total_chars_makes_the_review_incomplete(make_cfg, tmp_path):
    repo = write_repo(tmp_path, {"a.py": "".join(f"v_{i} = {i}\n" for i in range(40)), "b.py": "".join(f"w_{i} = {i}\n" for i in range(40))})
    cfg = make_cfg(limits={"max_total_chars": 700})
    llm = FakeLLM(investigator=[{"candidates": []}])

    report = review(cfg, repo, llm)

    assert report.status == Status.INCOMPLETE
    assert "max_total_chars" in report.coverage.limits_reached
    assert report.coverage.files_reviewed == 1


# ------------------------------------------------------------------------------
# Real DeepSeekClient accounting
def client(cfg, steps):
    fake = FakeOpenAI(steps)
    return DeepSeekClient(cfg.llm, cfg.limits, "test-key", client=fake), fake


def call(c, agent):
    from repo_security_reviewer.schemas import RawCandidates

    return c.complete_json(agent=agent, model="m", system="s", user="u", schema=RawCandidates)


def test_investigator_cannot_use_the_calls_reserved_for_the_reviewer(make_cfg):
    cfg = make_cfg(limits={"max_model_calls": 4, "reserved_for_review": 2})
    c, fake = client(cfg, [ok('{"candidates": []}')] * 4)

    call(c, "investigator")
    call(c, "investigator")
    with pytest.raises(BudgetExceeded):
        call(c, "investigator")
    assert c.calls_used == 2 and len(fake.requests) == 2  # the refused call never hit the API

    call(c, "reviewer")
    call(c, "reviewer")
    with pytest.raises(BudgetExceeded):
        call(c, "reviewer")
    assert c.calls_used == 4 == c.calls_limit and len(fake.requests) == 4


def test_every_retry_attempt_is_counted_against_the_budget(make_cfg):
    cfg = make_cfg(limits={"max_model_calls": 10, "reserved_for_review": 1}, llm={"max_retries": 2})
    c, fake = client(cfg, [timeout_error(), timeout_error(), ok('{"candidates": []}')])
    call(c, "investigator")
    assert c.calls_used == 3 and len(fake.requests) == 3


def test_a_repair_attempt_costs_a_call(make_cfg):
    cfg = make_cfg(limits={"max_model_calls": 10, "reserved_for_review": 1})
    c, _ = client(cfg, [ok("not json"), ok('{"candidates": []}')])
    call(c, "investigator")
    assert c.calls_used == 2


def test_retries_stop_when_the_budget_runs_out_mid_retry(make_cfg):
    cfg = make_cfg(limits={"max_model_calls": 3, "reserved_for_review": 2}, llm={"max_retries": 5})
    c, fake = client(cfg, [timeout_error()] * 6)  # investigator cap is 1 call
    with pytest.raises(BudgetExceeded):
        call(c, "investigator")
    assert c.calls_used == 1 and len(fake.requests) == 1


def test_real_client_accounting_end_to_end_gives_incomplete(make_cfg, tmp_path):
    cfg = make_cfg(
        limits={"max_chunk_chars": 600, "max_model_calls": 4, "reserved_for_review": 2},
        llm={"max_retries": 1},
    )
    repo = three_chunk_repo(tmp_path)
    evidence = find_evidence(repo, "mod_a.py", "value_a_3 = 3")
    fake = FakeOpenAI(
        [
            ok(json.dumps({"candidates": [candidate(evidence, category="insecure-config")]})),  # chunk 1, call 1
            timeout_error(),  # chunk 2, call 2; the retry would be call 3 = reserved for the reviewer
            ok(json.dumps({"verdicts": [confirmed("c1-0")]})),  # reviewer, call 3
        ]
    )
    llm = DeepSeekClient(cfg.llm, cfg.limits, "test-key", client=fake)

    report = review(cfg, repo, llm)

    assert report.status == Status.INCOMPLETE
    assert len(report.findings) == 1
    assert (report.coverage.model_calls_used, report.coverage.model_calls_limit) == (3, 4)
    assert LIMIT in report.coverage.limits_reached
    assert len(fake.requests) == 3
