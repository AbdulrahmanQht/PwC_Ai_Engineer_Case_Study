import time
from collections import Counter, defaultdict
from contextlib import contextmanager
from dataclasses import dataclass, field

from repo_security_reviewer.agents import Investigator, Reviewer, allowed_categories
from repo_security_reviewer.config import Config
from repo_security_reviewer.llm_client import (
    BudgetExceeded,
    LLMAuthError,
    LLMClient,
    LLMError,
)
from repo_security_reviewer.logging_setup import logger
from repo_security_reviewer.repo_source import RepoError, Repository, RepoSource
from repo_security_reviewer.schemas import (
    Candidate,
    Coverage,
    Finding,
    Report,
    ReportError,
    SkippedFile,
    Status,
    Verdict,
    VerdictType,
)
from repo_security_reviewer.selection import (
    UNSUPPORTED_FILE_TYPE,
    Selection,
    select_and_chunk,
)
from repo_security_reviewer.validation import (
    SEVERITY_RANK,
    dedupe,
    validate_candidates,
)

log = logger()

MAX_SKIPPED_IN_REPORT = 500
CHUNK_FAILED = "CHUNK_FAILED"
NOT_RUN_BUDGET = "NOT_RUN_MODEL_BUDGET"
LIMIT_MODEL_CALLS = "max_model_calls"

LIMITATIONS = [
    "Static review only: repository code was read as text and never executed.",
    "The Reviewer sees one file at a time, so issues that depend on code in other files may be missed or misjudged.",
    "Findings come from language models: false positives and missed issues are possible, and results can vary between runs.",
    "Repository content is treated as untrusted data, but prompt injection cannot be ruled out as an influence on model verdicts.",
    "Quotes are copied verbatim from the repository and may contain real secrets; treat this report as sensitive.",
    "Only the default branch head at review time was analyzed.",
]


@dataclass
class RunState:
    completed_chunks: set[int] = field(default_factory=set)
    failed_chunks: set[int] = field(default_factory=set)
    candidates_found: int = 0
    rejected: dict[str, int] = field(default_factory=dict)  # validator reasons
    reviewer_rejected: int = 0
    unreviewed: int = 0
    limits: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


@contextmanager
def _stage(name: str):
    start = time.perf_counter()
    log.info("Stage start | %s", name)
    try:
        yield
    finally:
        log.info(
            "Stage done | %s | %.0f ms", name, (time.perf_counter() - start) * 1000
        )


def _count(d: dict[str, int], key: str, n: int = 1) -> None:
    d[key] = d.get(key, 0) + n


def _add_limit(state: RunState, name: str) -> None:
    if name not in state.limits:
        state.limits.append(name)


def _failed(
    url: str,
    code: str,
    message: str,
    repo: Repository | None = None,
    coverage: Coverage | None = None,
) -> Report:
    log.error("Review failed | %s | %s", code, message)
    return Report(
        repository_url=repo.url if repo else url,
        commit_sha=repo.commit_sha if repo else None,
        status=Status.FAILED,
        error=ReportError(code=code, message=message),
        coverage=coverage or Coverage(),
    )


# ------------------------------------------------------------------------------
# Public entry point. Everything it needs is passed in, so tests can use fakes.
def run_review(url: str, cfg: Config, llm: LLMClient, source: RepoSource) -> Report:
    try:
        return _run(url, cfg, llm, source)
    except (
        Exception
    ):  # safety net: always produce a report; the traceback goes to the log
        log.exception("Unexpected error during review")
        return _failed(
            url, "INTERNAL_ERROR", "Unexpected error; see the log file for details."
        )


def _run(url: str, cfg: Config, llm: LLMClient, source: RepoSource) -> Report:
    state = RunState()

    with _stage("fetch"):
        try:
            repo = source.fetch(url)
        except RepoError as exc:
            return _failed(url, exc.code, exc.message)

    with _stage("select"):
        selection = select_and_chunk(repo.files, cfg)

    if not selection.chunks:
        if selection.files_reviewable == 0:
            code = "NO_REVIEWABLE_FILES"
            msg = f"No reviewable Python source or config files were found ({repo.discovered} files discovered)."
        else:
            code = "NOTHING_WITHIN_LIMITS"
            msg = "Reviewable files exist, but none fit within the configured size limits."
        return _failed(
            repo.url, code, msg, repo, _coverage(repo, selection, state, llm)
        )

    with _stage("investigate"):
        try:
            candidates = _investigate(selection, repo, cfg, llm, state)
        except LLMAuthError as exc:
            return _failed(
                repo.url,
                "AUTH_FAILED",
                str(exc),
                repo,
                _coverage(repo, selection, state, llm),
            )

    if not state.completed_chunks:
        return _failed(
            repo.url,
            "ALL_CHUNKS_FAILED",
            "Every chunk failed (model unavailable or returned unusable output).",
            repo,
            _coverage(repo, selection, state, llm),
        )

    with _stage("dedupe"):
        merged = dedupe(candidates)
        log.info("Dedupe | %d -> %d candidates", len(candidates), len(merged))

    with _stage("review"):
        findings = _review(merged, repo, cfg, llm, state)

    coverage = _coverage(repo, selection, state, llm)
    reasons = _incomplete_reasons(selection, state, coverage)
    status = Status.INCOMPLETE if reasons else Status.COMPLETED
    log.info(
        "Review finished | status=%s findings=%d calls=%d/%d",
        status.value,
        len(findings),
        llm.calls_used,
        llm.calls_limit,
    )
    return Report(
        repository_url=repo.url,
        commit_sha=repo.commit_sha,
        status=status,
        findings=findings,
        coverage=coverage,
        incomplete_reasons=reasons,
        limitations=_limitations(selection, repo),
    )


# ------------------------------------------------------------------------------
# Stage 1: Investigator on every chunk, evidence validated per chunk
def _investigate(
    selection: Selection, repo: Repository, cfg: Config, llm: LLMClient, state: RunState
) -> list[Candidate]:
    investigator = Investigator(llm, cfg)
    categories = set(allowed_categories(cfg))
    valid_all: list[Candidate] = []

    for chunk in selection.chunks:
        try:
            candidates, malformed = investigator.run(chunk)
        except LLMAuthError:
            raise  # whole review fails; run_review turns this into AUTH_FAILED
        except BudgetExceeded:
            _add_limit(state, LIMIT_MODEL_CALLS)
            log.warning(
                "Model call budget exhausted at chunk %d; stopping investigation",
                chunk.id,
            )
            break
        except LLMError as exc:
            state.failed_chunks.add(chunk.id)
            log.error("Chunk %d failed | %s: %s", chunk.id, type(exc).__name__, exc)
            continue

        state.completed_chunks.add(chunk.id)
        state.candidates_found += len(candidates) + malformed
        if malformed:
            _count(state.rejected, "CANDIDATE_MALFORMED", malformed)
        valid, rejected = validate_candidates(
            candidates, repo.files, chunk.paths, cfg.evidence, categories
        )
        for reason, n in rejected.items():
            _count(state.rejected, reason, n)
        valid_all.extend(valid)
    return valid_all


# ------------------------------------------------------------------------------
# Stage 2: Reviewer, one call per file batch, highest severity first
def _review(
    candidates: list[Candidate],
    repo: Repository,
    cfg: Config,
    llm: LLMClient,
    state: RunState,
) -> list[Finding]:
    reviewer = Reviewer(llm, cfg)
    batch_size = cfg.limits.max_candidates_per_review_call

    by_file: dict[str, list[Candidate]] = defaultdict(list)
    for c in candidates:
        by_file[c.file_path].append(c)
    for items in by_file.values():
        items.sort(key=lambda c: (-SEVERITY_RANK[c.severity_guess], c.line_start))
    order = sorted(
        by_file, key=lambda p: (-SEVERITY_RANK[by_file[p][0].severity_guess], p)
    )

    confirmed: list[tuple[Candidate, Verdict]] = []
    stopped = False
    for path in order:
        items = by_file[path]
        for i in range(0, len(items), batch_size):
            batch = items[i : i + batch_size]
            if stopped:
                state.unreviewed += len(batch)
                continue
            try:
                verdicts = reviewer.review_batch(path, repo.files[path], batch)
            except BudgetExceeded:
                stopped = True
                _add_limit(state, LIMIT_MODEL_CALLS)
                state.unreviewed += len(batch)
                log.warning(
                    "Model call budget exhausted; remaining candidates stay unreviewed"
                )
                continue
            except LLMAuthError as exc:
                stopped = True
                state.reasons.append(
                    "Reviewer stopped early: authentication or balance error"
                )
                state.unreviewed += len(batch)
                log.error("Reviewer auth failure | %s", exc)
                continue
            except LLMError as exc:
                state.unreviewed += len(batch)
                log.error("Review batch failed | %s: %s", type(exc).__name__, exc)
                continue

            for c in batch:
                v = verdicts.get(c.id)
                if v is None:
                    state.unreviewed += 1
                elif v.verdict == VerdictType.CONFIRMED:
                    if v.severity is None or v.confidence is None:
                        state.unreviewed += 1
                        log.warning(
                            "Invalid confirmed verdict %s | missing severity or confidence",
                            c.id,
                        )
                        continue

                    confirmed.append((c, v))
                else:
                    state.reviewer_rejected += 1
                    log.info(
                        "Reviewer rejected %s | reason_chars=%d",
                        c.id,
                        len(v.reject_reason or ""),
                    )

    confirmed.sort(
        key=lambda cv: (
            -SEVERITY_RANK[cv[1].severity],
            cv[0].file_path,
            cv[0].line_start,
        )
    )
    # Evidence fields (path, lines, quote) come from the validated candidate, never from the Reviewer.
    return [
        Finding(
            id=f"F-{n:03d}",
            title=c.title,
            severity=v.severity,
            category=c.category,
            file_path=c.file_path,
            line_start=c.line_start,
            line_end=c.line_end,
            quote=c.quote,
            explanation=v.explanation,
            remediation=v.remediation,
            confidence=v.confidence,
        )
        for n, (c, v) in enumerate(confirmed, start=1)
    ]


# ------------------------------------------------------------------------------
# Report parts
def _coverage(
    repo: Repository, selection: Selection, state: RunState, llm: LLMClient
) -> Coverage:
    chunk_ids: dict[str, set[int]] = defaultdict(set)
    for chunk in selection.chunks:
        for path in chunk.paths:
            chunk_ids[path].add(chunk.id)

    reviewed = 0
    not_reviewed: list[SkippedFile] = []
    for path, ids in sorted(chunk_ids.items()):
        if ids <= state.completed_chunks:  # every chunk containing this file finished
            reviewed += 1
        else:
            reason = CHUNK_FAILED if ids & state.failed_chunks else NOT_RUN_BUDGET
            not_reviewed.append(SkippedFile(path=path, reason=reason))

    skipped = repo.skipped + selection.skipped + selection.unreviewed + not_reviewed
    skipped = [s for s in skipped if s.reason != UNSUPPORTED_FILE_TYPE]
    counts = Counter(repo.skipped_counts)
    counts.update(selection.skipped_counts)
    counts.update(s.reason for s in selection.unreviewed)
    counts.update(s.reason for s in not_reviewed)

    limits = list(selection.limits_reached)
    limits += [x for x in state.limits if x not in limits]

    return Coverage(
        files_discovered=repo.discovered,
        files_reviewable=selection.files_reviewable,
        files_reviewed=reviewed,
        skipped_files=skipped[:MAX_SKIPPED_IN_REPORT],
        skipped_counts=dict(counts),
        chunks_planned=len(selection.chunks),
        chunks_completed=len(state.completed_chunks),
        chunks_failed=len(state.failed_chunks),
        model_calls_used=llm.calls_used,
        model_calls_limit=llm.calls_limit,
        limits_reached=limits,
        candidates_found=state.candidates_found,
        candidates_rejected_by_validator=state.rejected,
        candidates_rejected_by_reviewer=state.reviewer_rejected,
        candidates_unreviewed=state.unreviewed,
    )


def _incomplete_reasons(
    selection: Selection, state: RunState, cov: Coverage
) -> list[str]:
    reasons = list(state.reasons)
    reasons += [f"Limit reached: {name}" for name in cov.limits_reached]
    if cov.chunks_failed:
        reasons.append(
            f"{cov.chunks_failed} chunk(s) failed after retries and were not analyzed"
        )
    not_run = cov.chunks_planned - cov.chunks_completed - cov.chunks_failed
    if not_run > 0:
        reasons.append(
            f"{not_run} chunk(s) were not run because the model call budget was exhausted"
        )
    if selection.unreviewed:
        reasons.append(
            f"{len(selection.unreviewed)} reviewable file(s) were left out because of size limits"
        )
    if cov.candidates_unreviewed:
        reasons.append(
            f"{cov.candidates_unreviewed} candidate finding(s) were not reviewed and are not reported"
        )
    return reasons


def _limitations(selection: Selection, repo: Repository) -> list[str]:
    items = list(LIMITATIONS)
    unsupported = selection.skipped_counts.get(UNSUPPORTED_FILE_TYPE, 0)
    if unsupported:
        items.append(
            f"{unsupported} file(s) of unsupported types were not reviewed "
            "(only Python source and a small set of config file types are in scope)."
        )
    if repo.method == "archive":
        items.append(
            "The repository was obtained as a GitHub archive because git clone failed; "
            "files excluded from archives (export-ignore in .gitattributes) may be missing."
        )
    return items
