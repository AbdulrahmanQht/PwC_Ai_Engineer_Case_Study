import pytest

from repo_security_reviewer.llm_client import LLMAuthError, LLMTimeout
from repo_security_reviewer.pipeline import run_review
from repo_security_reviewer.repo_source import LocalDirSource
from repo_security_reviewer.schemas import Report, Status
from tests.fakes import (
    FakeLLM,
    answer_reviewer,
    candidate,
    find_evidence,
)


def review(cfg, repo_dir, llm):
    return run_review(
        "local://test",
        cfg,
        llm,
        LocalDirSource(repo_dir, cfg),
    )

# ------------------------------------------------------------------------------
# Successful review producing a valid report
def test_successful_review_produces_a_valid_report(cfg, vulnerable_repo):
    shell = find_evidence(
        vulnerable_repo,
        "app/views.py",
        "shell=True",
    )
    pickle = find_evidence(
        vulnerable_repo,
        "app/utils.py",
        "pickle.loads(blob)",
    )

    llm = FakeLLM(
        investigator=[
            {
                "candidates": [
                    candidate(shell, category="command-injection"),
                    candidate(pickle, category="unsafe-deserialization"),
                ]
            }
        ],
        reviewer=[answer_reviewer(reject={"c1-1"})] * 2,
    )

    report = review(cfg, vulnerable_repo, llm)

    assert report.status == Status.COMPLETED
    assert report.error is None and report.incomplete_reasons == []
    assert report.commit_sha == "local-fixture"
    assert [f.file_path for f in report.findings] == ["app/views.py"]

    finding = report.findings[0]
    assert finding.quote == "shell=True"
    assert finding.line_start == finding.line_end == shell["line_start"]
    assert finding.explanation and finding.remediation

    assert report.coverage.candidates_found == 2
    assert report.coverage.candidates_rejected_by_reviewer == 1
    assert report.coverage.candidates_unreviewed == 0
    assert 0 < report.coverage.files_reviewed == report.coverage.files_reviewable

    assert Report.model_validate_json(report.model_dump_json()) == report

# ------------------------------------------------------------------------------
# Rejection of wrong file, line range or quote
@pytest.mark.parametrize(
    "break_evidence, reason",
    [
        (
            lambda c: {**c, "file_path": "app/does_not_exist.py"},
            "FILE_NOT_IN_SNAPSHOT",
        ),
        (
            lambda c: {**c, "line_start": 500, "line_end": 500},
            "LINE_RANGE_INVALID",
        ),
        (
            lambda c: {**c, "quote": "this text is not in the file"},
            "QUOTE_NOT_FOUND_IN_RANGE",
        ),
        (
            lambda c: {**c, "line_start": 1, "line_end": 1},
            "QUOTE_NOT_FOUND_IN_RANGE",
        ),
    ],
)
def test_bad_evidence_is_excluded_and_counted(
    cfg,
    vulnerable_repo,
    break_evidence,
    reason,
):
    good = candidate(
        find_evidence(vulnerable_repo, "app/views.py", "shell=True")
    )
    llm = FakeLLM(
        investigator=[
            {"candidates": [break_evidence(good)]}
        ]
    )

    report = review(cfg, vulnerable_repo, llm)

    assert report.status == Status.COMPLETED
    assert report.findings == []
    assert report.coverage.candidates_found == 1
    assert report.coverage.candidates_rejected_by_validator == {reason: 1}
    assert llm.calls_used == 1

# ------------------------------------------------------------------------------
# Completed review with no findings
def test_completed_review_with_no_findings(cfg, clean_repo):
    llm = FakeLLM(investigator=[{"candidates": []}])

    report = review(cfg, clean_repo, llm)

    assert report.status == Status.COMPLETED
    assert report.findings == []
    assert report.error is None and report.incomplete_reasons == []
    assert report.commit_sha
    assert report.coverage.files_reviewed > 0
    assert report.coverage.candidates_found == 0
    assert llm.calls_used == 1


def test_no_reviewable_files_is_failed_not_an_all_clear(cfg, unsupported_repo):
    llm = FakeLLM()

    report = review(cfg, unsupported_repo, llm)

    assert report.status == Status.FAILED
    assert report.error is not None
    assert report.error.code == "NO_REVIEWABLE_FILES"
    assert report.findings == []
    assert report.commit_sha
    assert llm.calls_used == 0


def test_mixed_repo_reviews_python_and_counts_the_rest_as_skipped(
    cfg,
    mixed_repo,
):
    llm = FakeLLM(investigator=[{"candidates": []}])

    report = review(cfg, mixed_repo, llm)

    assert report.status == Status.COMPLETED
    assert report.coverage.files_reviewed == 1
    assert report.coverage.skipped_counts.get("UNSUPPORTED_FILE_TYPE", 0) >= 1
    assert any("unsupported" in line for line in report.limitations)

# ------------------------------------------------------------------------------
# Model failures at pipeline level
def test_every_chunk_failing_gives_a_failed_report(cfg, vulnerable_repo):
    llm = FakeLLM(
        investigator=[LLMTimeout("timed out")]
    )

    report = review(cfg, vulnerable_repo, llm)

    assert report.status == Status.FAILED
    assert report.error is not None
    assert report.error.code == "ALL_CHUNKS_FAILED"
    assert report.coverage.chunks_failed == 1
    assert report.findings == []


def test_authentication_failure_gives_a_failed_report(cfg, vulnerable_repo):
    llm = FakeLLM(
        investigator=[LLMAuthError("bad key")]
    )

    report = review(cfg, vulnerable_repo, llm)

    assert report.status == Status.FAILED
    assert report.error is not None
    assert report.error.code == "AUTH_FAILED"


def test_reviewer_failure_gives_an_incomplete_report(cfg, vulnerable_repo):
    shell = find_evidence(
        vulnerable_repo,
        "app/views.py",
        "shell=True",
    )

    llm = FakeLLM(
        investigator=[
            {"candidates": [candidate(shell)]}
        ],
        reviewer=[
            LLMTimeout("timed out")
        ],
    )

    report = review(cfg, vulnerable_repo, llm)

    assert report.status == Status.INCOMPLETE
    assert report.findings == []
    assert report.coverage.candidates_unreviewed == 1
    assert report.incomplete_reasons
