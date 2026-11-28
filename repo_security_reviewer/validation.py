from collections.abc import Mapping
from enum import StrEnum
from pathlib import PurePosixPath, PureWindowsPath

from repo_security_reviewer.config import EvidenceConfig
from repo_security_reviewer.logging_setup import logger
from repo_security_reviewer.schemas import Candidate, Severity

log = logger()


class Reason(StrEnum):
    PATH_INVALID = "PATH_INVALID"
    FILE_NOT_IN_SNAPSHOT = "FILE_NOT_IN_SNAPSHOT"
    FILE_NOT_IN_CHUNK = "FILE_NOT_IN_CHUNK"
    LINE_RANGE_INVALID = "LINE_RANGE_INVALID"
    SPAN_TOO_LARGE = "SPAN_TOO_LARGE"
    QUOTE_EMPTY = "QUOTE_EMPTY"
    QUOTE_TOO_LONG = "QUOTE_TOO_LONG"
    QUOTE_NOT_FOUND_IN_RANGE = "QUOTE_NOT_FOUND_IN_RANGE"
    CATEGORY_INVALID = "CATEGORY_INVALID"
    QUOTE_TOO_SHORT = "QUOTE_TOO_SHORT"


SEVERITY_RANK = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


def split_lines(text: str) -> list[str]:
    """The one definition of 'line N' (1-indexed). selection.py must number lines the same way."""
    lines = text.replace("\r\n", "\n").split("\n")
    if lines and lines[-1] == "":  # trailing newline is not an extra line
        lines.pop()
    return lines


def check_evidence(
    c: Candidate,
    snapshot: Mapping[str, str],
    shown_paths: set[str],
    cfg: EvidenceConfig,
    allowed_categories: set[str] | None = None,
) -> Reason | None:
    """Return None if the evidence matches the snapshot, else the reason it was rejected."""
    if allowed_categories is not None and c.category not in allowed_categories:
        return Reason.CATEGORY_INVALID
    path = c.file_path
    if (
        PurePosixPath(path).is_absolute()
        or PureWindowsPath(path).drive
        or "\\" in path
        or ".." in PurePosixPath(path).parts
    ):
        return Reason.PATH_INVALID
    if path not in snapshot:
        return Reason.FILE_NOT_IN_SNAPSHOT
    if path not in shown_paths:
        return Reason.FILE_NOT_IN_CHUNK

    lines = split_lines(snapshot[path])
    if not (1 <= c.line_start <= c.line_end <= len(lines)):
        return Reason.LINE_RANGE_INVALID
    if c.line_end - c.line_start + 1 > cfg.max_line_span:
        return Reason.SPAN_TOO_LARGE

    if not c.quote.strip():
        return Reason.QUOTE_EMPTY
    if len(c.quote.strip()) < cfg.min_quote_chars:
        return Reason.QUOTE_TOO_SHORT
    if len(c.quote) > cfg.max_quote_chars:
        return Reason.QUOTE_TOO_LONG

    # Only normalization: line endings. No trimming, no case folding.
    quote = c.quote.replace("\r\n", "\n")
    if quote not in "\n".join(lines[c.line_start - 1 : c.line_end]):
        return Reason.QUOTE_NOT_FOUND_IN_RANGE
    return None


def tighten_range(c: Candidate, snapshot: Mapping[str, str]) -> Candidate:
    """Shrink the line range to the lines the quote actually occupies."""
    lines = split_lines(snapshot[c.file_path])[c.line_start - 1 : c.line_end]
    joined = "\n".join(lines)
    quote = c.quote.replace("\r\n", "\n")
    idx = joined.find(quote)
    if idx < 0:
        return c
    start = c.line_start + joined[:idx].count("\n")
    return c.model_copy(
        update={"line_start": start, "line_end": start + quote.count("\n")}
    )


def validate_candidates(
    candidates: list[Candidate],
    snapshot: Mapping[str, str],
    shown_paths: set[str],
    cfg: EvidenceConfig,
    allowed_categories: set[str] | None = None,
) -> tuple[list[Candidate], dict[str, int]]:
    """Split into (valid candidates, rejection counts by reason code)."""
    valid: list[Candidate] = []
    rejected: dict[str, int] = {}
    for c in candidates:
        reason = check_evidence(c, snapshot, shown_paths, cfg, allowed_categories)
        if reason is None:
            valid.append(tighten_range(c, snapshot))
        else:
            rejected[reason.value] = rejected.get(reason.value, 0) + 1
            # Quote text is deliberately not logged (it may be a real secret).
            log.warning(
                "Rejected candidate %r | %s:%s-%s | reason=%s",
                c.title,
                c.file_path,
                c.line_start,
                c.line_end,
                reason.value,
            )
    return valid, rejected


def dedupe(candidates: list[Candidate]) -> list[Candidate]:
    """Same file + same category + overlapping lines -> keep one.

    Keeps the higher severity_guess (tie: longer quote). The winner keeps its own
    validated evidence; ranges are never unioned.
    """
    groups: dict[tuple[str, str], list[Candidate]] = {}
    for c in candidates:
        groups.setdefault((c.file_path, c.category), []).append(c)

    kept: list[Candidate] = []
    for (path, category), items in groups.items():
        items.sort(key=lambda c: (c.line_start, c.line_end))
        cluster: list[Candidate] = []
        cluster_end = 0
        for c in items + [None]:  # sentinel flushes the last cluster
            if c is not None and cluster and c.line_start <= cluster_end:
                cluster.append(c)
                cluster_end = max(cluster_end, c.line_end)
                continue
            if cluster:
                best = max(
                    cluster,
                    key=lambda x: (SEVERITY_RANK[x.severity_guess], len(x.quote)),
                )
                kept.append(best)
                if len(cluster) > 1:
                    log.info(
                        "Dedupe: merged %d overlapping candidates in %s (%s)",
                        len(cluster),
                        path,
                        category,
                    )
            if c is not None:
                cluster, cluster_end = [c], c.line_end
    return kept
