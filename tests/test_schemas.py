"""Schema invariants and tolerant parsing of model output."""
import pytest
from pydantic import ValidationError

from repo_security_reviewer.agents import MAX_CANDIDATES_PER_CHUNK, Investigator, Reviewer
from repo_security_reviewer.llm_client import LLMMalformedOutput, _parse
from repo_security_reviewer.schemas import (
    Candidate,
    Confidence,
    Coverage,
    Finding,
    InvestigatorResponse,
    RawCandidates,
    Report,
    ReportError,
    Severity,
    Status,
    Verdict,
)
from repo_security_reviewer.selection import Chunk, Segment
from tests.fakes import FakeLLM, confirmed, rejected

SHA = "a" * 40


# ------------------------------------------------------------------------------
# Builders
def cand_data(**overrides):
    data = {
        "file_path": "app.py", "line_start": 3, "line_end": 3, "quote": "eval(user_input)",
        "category": "code-injection", "title": "t", "hypothesis": "h", "severity_guess": "high",
    }
    data.update(overrides)
    return data


def finding_data(**overrides):
    data = {
        "id": "F-001", "title": "t", "severity": "high", "category": "code-injection", "file_path": "app.py",
        "line_start": 3, "line_end": 3, "quote": "eval(user_input)", "explanation": "e", "remediation": "r", "confidence": "medium",
    }
    data.update(overrides)
    return data


def make_finding(**overrides) -> Finding:
    return Finding(**finding_data(**overrides))


def make_report(**overrides) -> Report:
    data = {"repository_url": "https://github.com/o/r", "status": "completed", "commit_sha": SHA}
    data.update(overrides)
    return Report(**data)


# ------------------------------------------------------------------------------
# Line ranges and field limits
@pytest.mark.parametrize(
    "start, end, valid",
    [(1, 1, True), (5, 5, True), (3, 9, True), (0, 1, False), (-1, 3, False), (5, 4, False), (1, 0, False)],
)
def test_line_range_invariants(start, end, valid):
    for factory in (lambda: Candidate(**cand_data(line_start=start, line_end=end)), lambda: make_finding(line_start=start, line_end=end)):
        if valid:
            factory()
        else:
            with pytest.raises(ValidationError):
                factory()


@pytest.mark.parametrize(
    "overrides",
    [
        {"file_path": ""}, {"category": ""}, {"title": ""}, {"hypothesis": ""},
        {"title": "t" * 201}, {"hypothesis": "h" * 801},
        {"severity_guess": "HIGH"}, {"severity_guess": "urgent"}, {"line_start": "abc"}, {"line_start": 1.5},
    ],
)
def test_candidate_rejects_bad_fields(overrides):
    with pytest.raises(ValidationError):
        Candidate(**cand_data(**overrides))


def test_candidate_limits_are_inclusive_and_id_defaults_to_empty():
    c = Candidate(**cand_data(title="t" * 200, hypothesis="h" * 800))
    assert c.id == ""


@pytest.mark.parametrize("missing", ["file_path", "line_start", "line_end", "quote", "category", "title", "hypothesis", "severity_guess"])
def test_candidate_requires_every_evidence_field(missing):
    data = cand_data()
    del data[missing]
    with pytest.raises(ValidationError):
        Candidate(**data)


def test_candidate_quote_may_be_empty_here_because_the_validator_owns_that_rule():
    assert Candidate(**cand_data(quote="")).quote == ""  # rejected later as QUOTE_EMPTY with a counted reason


@pytest.mark.parametrize("value", ["12", 12.0])
def test_numeric_strings_and_whole_floats_are_accepted_for_line_numbers(value):
    c = Candidate(**cand_data(line_start=value, line_end=value))
    assert (c.line_start, c.line_end) == (12, 12)


# ------------------------------------------------------------------------------
# Verdict invariants
def verdict_data(**overrides):
    data = dict(confirmed("c1-0"))
    data.update(overrides)
    return data


def test_valid_verdicts():
    assert Verdict(**confirmed("c1-0")).verdict == "confirmed"
    assert Verdict(**rejected("c1-0")).verdict == "rejected"


@pytest.mark.parametrize(
    "field, empty",
    [("severity", None), ("confidence", None), ("explanation", ""), ("remediation", "")],
)
def test_confirmed_verdict_needs_every_field(field, empty):
    with pytest.raises(ValidationError, match=field):
        Verdict(**verdict_data(**{field: empty}))


def test_rejected_verdict_needs_a_reason():
    with pytest.raises(ValidationError, match="reject_reason"):
        Verdict(**rejected("c1-0", reason=""))


@pytest.mark.parametrize(
    "overrides",
    [
        {"candidate_id": ""}, {"verdict": "maybe"}, {"verdict": "CONFIRMED"}, {"severity": "extreme"}, {"confidence": "certain"},
        {"explanation": "e" * 1501}, {"remediation": "r" * 801},
    ],
)
def test_verdict_rejects_bad_fields(overrides):
    with pytest.raises(ValidationError):
        Verdict(**verdict_data(**overrides))


def test_reject_reason_limit():
    Verdict(**rejected("c1-0", reason="r" * 500))
    with pytest.raises(ValidationError):
        Verdict(**rejected("c1-0", reason="r" * 501))


def test_verdict_has_no_evidence_fields_and_ignores_extras():
    v = Verdict(**verdict_data(file_path="other.py", line_start=9, quote="forged"))
    assert not hasattr(v, "file_path") and not hasattr(v, "quote") and not hasattr(v, "line_start")


# ------------------------------------------------------------------------------
# Report status invariants
def test_valid_reports_of_each_status():
    assert make_report().status == Status.COMPLETED
    assert make_report(findings=[make_finding()]).findings
    assert make_report(status="incomplete", incomplete_reasons=["Limit reached: max_model_calls"]).status == Status.INCOMPLETE
    assert make_report(status="failed", commit_sha=None, error=ReportError(code="X", message="m")).status == Status.FAILED
    assert make_report(status="failed", error=ReportError(code="X", message="m")).commit_sha == SHA  # a failed review may still know the SHA


@pytest.mark.parametrize(
    "overrides",
    [
        {"commit_sha": None},
        {"commit_sha": ""},
        {"error": ReportError(code="X", message="m")},
        {"incomplete_reasons": ["a reason"]},
        {"status": "incomplete"},
        {"status": "incomplete", "incomplete_reasons": []},
        {"status": "incomplete", "commit_sha": None, "incomplete_reasons": ["r"]},
        {"status": "incomplete", "incomplete_reasons": ["r"], "error": ReportError(code="X", message="m")},
        {"status": "failed"},
        {"status": "failed", "commit_sha": None},
        {"status": "failed", "error": ReportError(code="X", message="m"), "findings": [make_finding()]},
        {"status": "unknown"},
    ],
)
def test_inconsistent_reports_are_rejected(overrides):
    with pytest.raises(ValidationError):
        make_report(**overrides)


def test_completed_with_zero_findings_is_valid_and_distinct_from_failed():
    done = make_report()
    failed = make_report(status="failed", error=ReportError(code="NO_REVIEWABLE_FILES", message="m"))
    assert done.findings == [] and done.error is None
    assert done.model_dump()["status"] != failed.model_dump()["status"]


@pytest.mark.parametrize(
    "report",
    [
        make_report(),
        make_report(findings=[make_finding()]),
        make_report(status="incomplete", incomplete_reasons=["Limit reached: x"], coverage=Coverage(model_calls_used=3, model_calls_limit=4, limits_reached=["x"])),
        make_report(status="failed", commit_sha=None, error=ReportError(code="REPO_NOT_FOUND_OR_PRIVATE", message="m")),
    ],
)
def test_reports_survive_a_json_round_trip(report):
    assert Report.model_validate_json(report.model_dump_json()) == report


def test_enums_serialize_as_plain_strings_and_schema_version_is_present():
    data = make_report(findings=[make_finding()]).model_dump(mode="json")
    assert data["status"] == "completed" and data["schema_version"] == "1.0"
    assert data["findings"][0]["severity"] == "high" and data["findings"][0]["confidence"] == "medium"
    assert isinstance(Severity.HIGH, str) and isinstance(Confidence.LOW, str)


def test_default_containers_are_not_shared_between_instances():
    a, b = make_report(), make_report()
    a.findings.append(make_finding())
    a.limitations.append("only on a")
    a.coverage.skipped_files.append({"path": "x", "reason": "y"})
    assert b.findings == [] and b.limitations == [] and b.coverage.skipped_files == []
    assert Coverage().skipped_counts is not Coverage().skipped_counts


@pytest.mark.parametrize(
    "field",
    ["files_discovered", "files_reviewable", "files_reviewed", "chunks_planned", "chunks_completed", "chunks_failed",
     "model_calls_used", "model_calls_limit", "candidates_found", "candidates_rejected_by_reviewer", "candidates_unreviewed"],
)
def test_coverage_counters_cannot_be_negative(field):
    Coverage(**{field: 0})
    with pytest.raises(ValidationError):
        Coverage(**{field: -1})


@pytest.mark.parametrize("field", ["explanation", "remediation"])
def test_finding_needs_explanation_and_remediation(field):
    with pytest.raises(ValidationError):
        make_finding(**{field: ""})


# ------------------------------------------------------------------------------
# Tolerant parsing: llm_client._parse
@pytest.mark.parametrize(
    "raw",
    [
        '{"candidates": []}',
        '  \n{"candidates": []}\n  ',
        '```json\n{"candidates": []}\n```',
        '```\n{"candidates": []}\n```',
        '```json\n{"candidates": []}```',
    ],
)
def test_parse_accepts_plain_padded_and_fenced_json(raw):
    assert _parse(raw, RawCandidates).candidates == []


def test_parse_ignores_unknown_keys_and_fills_defaults():
    assert _parse('{"candidates": [], "notes": "hi", "extra": {"a": 1}}', RawCandidates).candidates == []
    assert _parse("{}", RawCandidates).candidates == []


@pytest.mark.parametrize(
    "raw",
    ["", "   ", "null", "[]", "[1, 2]", '"text"', '{"candidates": null}', '{"candidates": "oops"}', '{"candidates": ["a string"]}', '{"candidates": [', "```json\n```", "I found no issues."],
)
def test_parse_rejects_unusable_output_with_a_typed_error(raw):
    with pytest.raises(LLMMalformedOutput):
        _parse(raw, RawCandidates)


def test_parse_error_lists_a_bounded_number_of_problems_and_never_echoes_the_input():
    raw = '{"candidates": [' + ",".join(['"SECRET-VALUE-1234"'] * 20) + "]}"
    with pytest.raises(LLMMalformedOutput) as exc:
        _parse(raw, RawCandidates)
    assert "SECRET-VALUE-1234" not in str(exc.value)
    assert str(exc.value).count(";") <= 4  # at most 5 problems


def test_raw_candidates_keep_items_as_plain_dicts_so_one_bad_item_cannot_sink_the_rest():
    parsed = RawCandidates.model_validate({"candidates": [cand_data(), {"nonsense": True}]})
    assert len(parsed.candidates) == 2
    with pytest.raises(ValidationError):
        InvestigatorResponse.model_validate({"candidates": [cand_data(), {"nonsense": True}]})  # the strict model would


# ------------------------------------------------------------------------------
# Tolerant parsing: Investigator
def chunk(chunk_id=1):
    return Chunk(id=chunk_id, segments=[Segment("app.py", 1, 3, "    1 | x = 1")])


def run_investigator(cfg, items, chunk_id=1):
    llm = FakeLLM(investigator=[{"candidates": items}])
    return Investigator(llm, cfg).run(chunk(chunk_id))


def test_malformed_candidates_are_dropped_and_counted_while_good_ones_survive(cfg):
    good = cand_data()
    items = [good, {"file_path": "app.py"}, cand_data(severity_guess="apocalyptic"), cand_data(line_start=9, line_end=2), dict(good)]
    candidates, malformed = run_investigator(cfg, items)
    assert len(candidates) == 2 and malformed == 3


def test_ids_are_assigned_by_our_code_and_a_model_supplied_id_is_ignored(cfg):
    items = [{**cand_data(), "id": "evil"}, {**cand_data(), "id": "c9-9"}, {"bad": 1}, cand_data()]
    candidates, _ = run_investigator(cfg, items, chunk_id=7)
    assert [c.id for c in candidates] == ["c7-0", "c7-1", "c7-2"]  # numbering skips nothing and ignores dropped items


def test_extra_fields_on_a_candidate_are_ignored(cfg):
    candidates, malformed = run_investigator(cfg, [{**cand_data(), "confidence": "certain", "run_this": "rm -rf /"}])
    assert malformed == 0 and not hasattr(candidates[0], "run_this")


def test_too_many_candidates_are_trimmed_not_fatal(cfg):
    candidates, malformed = run_investigator(cfg, [cand_data(line_start=i + 1, line_end=i + 1) for i in range(MAX_CANDIDATES_PER_CHUNK + 5)])
    assert len(candidates) == MAX_CANDIDATES_PER_CHUNK and malformed == 0
    assert candidates[-1].id == f"c1-{MAX_CANDIDATES_PER_CHUNK - 1}"


def test_empty_response_means_no_candidates(cfg):
    assert run_investigator(cfg, []) == ([], 0)


# ------------------------------------------------------------------------------
# Tolerant parsing: Reviewer
FILE_TEXT = "import os\nos.system(cmd)\nx = eval(y)\n"


def batch(*ids):
    lines = {"c1-0": (2, "os.system(cmd)"), "c1-1": (3, "eval(y)")}
    return [Candidate(**cand_data(id=i, line_start=lines[i][0], line_end=lines[i][0], quote=lines[i][1])) for i in ids]


def review_batch(cfg, verdicts, ids=("c1-0", "c1-1")):
    llm = FakeLLM(reviewer=[{"verdicts": verdicts}])
    return Reviewer(llm, cfg).review_batch("app.py", FILE_TEXT, batch(*ids))


def test_reviewer_maps_verdicts_by_candidate_id_in_any_order(cfg):
    got = review_batch(cfg, [rejected("c1-1"), confirmed("c1-0")])
    assert got["c1-0"].verdict == "confirmed" and got["c1-1"].verdict == "rejected"


def test_reviewer_ignores_unknown_ids_and_keeps_the_first_duplicate(cfg):
    got = review_batch(cfg, [confirmed("c1-0"), rejected("c1-0"), confirmed("c9-9"), rejected("c1-1")])
    assert set(got) == {"c1-0", "c1-1"}
    assert got["c1-0"].verdict == "confirmed"


def test_missing_verdicts_are_simply_absent_so_the_pipeline_counts_them_unreviewed(cfg):
    assert set(review_batch(cfg, [confirmed("c1-0")])) == {"c1-0"}
    assert review_batch(cfg, []) == {}


def test_one_malformed_verdict_does_not_discard_the_valid_ones(cfg):
    broken = {"candidate_id": "c1-1", "verdict": "confirmed", "severity": "high"}  # no confidence/explanation/remediation
    got = review_batch(cfg, [confirmed("c1-0"), broken])
    assert set(got) == {"c1-0"}
