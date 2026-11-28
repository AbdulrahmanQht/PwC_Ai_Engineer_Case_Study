"""validation.dedupe: same file + same category + overlapping lines -> one candidate."""
import itertools

import pytest

from repo_security_reviewer.schemas import Candidate
from repo_security_reviewer.validation import dedupe


def cand(cid, *, path="a.py", category="sql-injection", start=1, end=1, quote="q" * 10, severity="medium"):
    return Candidate(
        id=cid, file_path=path, line_start=start, line_end=end, quote=quote,
        category=category, title="t", hypothesis="h", severity_guess=severity,
    )


def ids(items):
    return sorted(c.id for c in items)


def test_empty_and_single_inputs():
    assert dedupe([]) == []
    only = cand("c1")
    assert dedupe([only]) == [only]


def test_exact_duplicates_collapse_to_one():
    assert len(dedupe([cand("c1", start=4, end=4), cand("c2", start=4, end=4)])) == 1


@pytest.mark.parametrize(
    "a, b",
    [
        ((10, 12), (12, 14)),  # touching on one line
        ((10, 20), (12, 14)),  # one inside the other
        ((12, 14), (10, 20)),
        ((10, 12), (11, 13)),
    ],
)
def test_overlapping_ranges_merge(a, b):
    kept = dedupe([cand("c1", start=a[0], end=a[1]), cand("c2", start=b[0], end=b[1])])
    assert len(kept) == 1


def test_adjacent_but_not_overlapping_ranges_stay_separate():
    assert ids(dedupe([cand("c1", start=3, end=4), cand("c2", start=5, end=6)])) == ["c1", "c2"]


def test_different_category_or_file_is_never_merged():
    kept = dedupe(
        [
            cand("c1", start=5, end=5),
            cand("c2", start=5, end=5, category="command-injection"),
            cand("c3", start=5, end=5, path="b.py"),
        ]
    )
    assert ids(kept) == ["c1", "c2", "c3"]


def test_higher_severity_guess_wins():
    kept = dedupe([cand("low", start=1, end=3, severity="low"), cand("crit", start=2, end=2, severity="critical"), cand("med", start=3, end=3)])
    assert ids(kept) == ["crit"]


def test_equal_severity_keeps_the_longer_quote():
    kept = dedupe([cand("short", start=1, end=2, quote="a" * 8), cand("long", start=2, end=3, quote="a" * 40)])
    assert ids(kept) == ["long"]


def test_winner_keeps_its_own_evidence_and_ranges_are_not_unioned():
    kept = dedupe([cand("c1", start=10, end=12, severity="low"), cand("c2", start=12, end=15, severity="high", quote="winner quote")])
    assert len(kept) == 1
    assert (kept[0].id, kept[0].line_start, kept[0].line_end, kept[0].quote) == ("c2", 12, 15, "winner quote")


@pytest.mark.parametrize("seed_order", list(itertools.permutations(range(4))))
def test_result_does_not_depend_on_input_order(seed_order):
    base = [
        cand("a", start=1, end=3, severity="low"),
        cand("b", start=2, end=2, severity="high"),
        cand("c", start=20, end=21, severity="medium", quote="x" * 12),
        cand("d", start=40, end=40, category="xss"),
    ]
    kept = dedupe([base[i] for i in seed_order])
    assert ids(kept) == ["b", "c", "d"]


def test_inputs_are_not_modified():
    items = [cand("c1", start=1, end=3), cand("c2", start=2, end=2)]
    snapshot = [c.model_copy() for c in items]
    dedupe(items)
    assert items == snapshot
