import pytest

from repo_security_reviewer.schemas import Candidate
from repo_security_reviewer.validation import check_evidence, validate_candidates

SNAPSHOT = {"app.py": "import os\n\nresult = eval(user_input)\nvalue = 1\n"}
CATEGORIES = {"code-injection"}


def make(**overrides) -> Candidate:
    data = {
        "file_path": "app.py",
        "line_start": 3,
        "line_end": 3,
        "quote": "eval(user_input)",
        "category": "code-injection",
        "title": "t",
        "hypothesis": "h",
        "severity_guess": "high",
    }
    data.update(overrides)
    return Candidate(**data)


def check(c: Candidate, cfg, snapshot=SNAPSHOT, shown=None):
    shown = {c.file_path} if shown is None else shown
    result = check_evidence(c, snapshot, shown, cfg.evidence, CATEGORIES)
    return result.value if result else None


@pytest.mark.parametrize(
    "overrides, expected",
    [
        ({}, None),
        ({"file_path": "../app.py"}, "PATH_INVALID"),
        ({"file_path": "/etc/app.py"}, "PATH_INVALID"),
        ({"file_path": "dir\\app.py"}, "PATH_INVALID"),
        ({"file_path": "missing.py"}, "FILE_NOT_IN_SNAPSHOT"),
        ({"line_start": 50, "line_end": 50}, "LINE_RANGE_INVALID"),
        ({"line_start": 5, "line_end": 5}, "LINE_RANGE_INVALID"),
        ({"quote": "   "}, "QUOTE_EMPTY"),
        ({"quote": "eval"}, "QUOTE_TOO_SHORT"),
        ({"quote": "x" * 601}, "QUOTE_TOO_LONG"),
        ({"quote": "value = 1"}, "QUOTE_NOT_FOUND_IN_RANGE"),
        ({"quote": "EVAL(USER_INPUT)"}, "QUOTE_NOT_FOUND_IN_RANGE"),
        ({"category": "not-a-category"}, "CATEGORY_INVALID"),
    ],
)
def test_evidence_check(cfg, overrides, expected):
    assert check(make(**overrides), cfg) == expected


def test_file_not_shown_in_chunk_is_rejected(cfg):
    assert check(make(), cfg, shown=set()) == "FILE_NOT_IN_CHUNK"


def test_span_too_large_is_rejected(cfg):
    snapshot = {"big.py": "\n".join(f"x{i} = {i}" for i in range(40))}
    c = make(
        file_path="big.py",
        line_start=1,
        line_end=35,
        quote="x0 = 0",
    )
    assert check(c, cfg, snapshot=snapshot) == "SPAN_TOO_LARGE"


def test_crlf_files_match_quotes_with_either_line_ending(cfg):
    snapshot = {"win.py": "a = 1\r\nresult = eval(x)\r\n"}
    for quote in (
        "a = 1\nresult = eval(x)",
        "a = 1\r\nresult = eval(x)",
    ):
        c = make(
            file_path="win.py",
            line_start=1,
            line_end=2,
            quote=quote,
        )
        assert check(c, cfg, snapshot=snapshot) is None


def test_validate_candidates_splits_valid_from_rejected_and_counts(cfg):
    good = make()
    wrong_quote = make(quote="not in the file at all")
    wrong_file = make(file_path="missing.py")

    valid, rejected = validate_candidates(
        [good, wrong_quote, wrong_file],
        SNAPSHOT,
        {"app.py"},
        cfg.evidence,
        CATEGORIES,
    )

    assert valid == [good]
    assert rejected == {
        "QUOTE_NOT_FOUND_IN_RANGE": 1,
        "FILE_NOT_IN_SNAPSHOT": 1,
    }
