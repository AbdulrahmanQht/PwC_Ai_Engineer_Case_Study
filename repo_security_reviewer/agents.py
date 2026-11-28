import ast
import re

from pydantic import ValidationError

from repo_security_reviewer.config import Config
from repo_security_reviewer.llm_client import LLMClient
from repo_security_reviewer.logging_setup import logger
from repo_security_reviewer.prompts import (
    investigator_prompt,
    new_boundary,
    reviewer_prompt,
    wrap_untrusted,
)
from repo_security_reviewer.schemas import (
    Candidate,
    InvestigatorResponse,
    ReviewerResponse,
    Verdict,
    RawCandidates,
    RawVerdicts
)
from repo_security_reviewer.selection import Chunk
from repo_security_reviewer.validation import split_lines

log = logger()

MAX_CANDIDATES_PER_CHUNK = 20
MAX_CONTEXT_LINES = (
    200  # if the enclosing function/class is bigger, use a window instead
)
WINDOW_LINES = 40  # lines either side of the flagged range (fallback context)
MAX_IMPORT_LINES = 40


def allowed_categories(cfg: Config) -> list[str]:
    return sorted({c for lang in cfg.languages.values() for c in lang.categories})


def _numbered(lines: list[str], start: int, end: int) -> str:
    # Same "   12 | code" format as selection.py, so both agents show line numbers alike.
    return "\n".join(f"{n:>5} | {lines[n - 1]}" for n in range(start, end + 1))


# ------------------------------------------------------------------------------
# Investigator
class Investigator:
    def __init__(self, llm: LLMClient, cfg: Config):
        self.llm, self.cfg = llm, cfg
        self.boundary = new_boundary()
        self.categories = allowed_categories(cfg)
        self.hints = " ".join(lang.prompt_hints for lang in cfg.languages.values())

    def run(self, chunk: Chunk) -> tuple[list[Candidate], int]:
        """One model call. Returns (valid candidates, number of malformed items dropped)."""
        system, user = investigator_prompt(
            chunk.render(), self.categories, self.hints, self.boundary, MAX_CANDIDATES_PER_CHUNK
        )
        resp = self.llm.complete_json(
            agent="investigator",
            model=self.cfg.llm.investigator_model,
            system=system,
            user=user,
            schema=RawCandidates,
        )
        candidates: list[Candidate] = []
        malformed = 0
        for item in resp.candidates:
            try:
                candidates.append(Candidate.model_validate(item))
            except ValidationError:
                malformed += 1
        if malformed:
            log.warning("Chunk %d: dropped %d malformed candidate(s)", chunk.id, malformed)
        if len(candidates) > MAX_CANDIDATES_PER_CHUNK:
            log.warning("Chunk %d: model returned %d candidates, keeping %d",
                        chunk.id, len(candidates), MAX_CANDIDATES_PER_CHUNK)
            candidates = candidates[:MAX_CANDIDATES_PER_CHUNK]
        for i, c in enumerate(candidates):
            c.id = f"c{chunk.id}-{i}"
        log.info("Investigator | chunk=%d files=%d candidates=%d malformed=%d",
                    chunk.id, len(chunk.paths), len(candidates), malformed)
        return candidates, malformed


# ------------------------------------------------------------------------------
# Reviewer context
def _enclosing_range(tree: ast.AST, start: int, end: int) -> tuple[int, int] | None:
    """Smallest function/class that fully contains [start, end]."""
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            first = min([node.lineno] + [d.lineno for d in node.decorator_list])
            last = node.end_lineno or node.lineno
            if (
                first <= start
                and end <= last
                and (best is None or last - first < best[1] - best[0])
            ):
                best = (first, last)
    return best


def build_context(file_text: str, c: Candidate) -> tuple[int, int, str]:
    """Numbered code around a candidate: its enclosing function/class, else a +-40 line window."""
    lines = split_lines(file_text)
    span = None
    try:
        span = _enclosing_range(ast.parse(file_text), c.line_start, c.line_end)
    except (SyntaxError, RecursionError, ValueError, MemoryError):
        pass  # not parseable Python (or a config file): use the window
    if span is None or span[1] - span[0] + 1 > MAX_CONTEXT_LINES:
        span = (
            max(1, c.line_start - WINDOW_LINES),
            min(len(lines), c.line_end + WINDOW_LINES),
        )
    return span[0], span[1], _numbered(lines, *span)


def file_imports(file_text: str) -> str:
    found = [l for l in split_lines(file_text) if re.match(r"(import|from)\s", l)]
    return "\n".join(found[:MAX_IMPORT_LINES])


# ------------------------------------------------------------------------------
# Reviewer
class Reviewer:
    def __init__(self, llm: LLMClient, cfg: Config):
        self.llm, self.cfg = llm, cfg
        self.boundary = new_boundary()

    def review_batch(
        self, file_path: str, file_text: str, batch: list[Candidate]
    ) -> dict[str, Verdict]:
        """One model call for up to max_candidates_per_review_call candidates from ONE file.

        Returns {candidate_id: Verdict}. Candidates the model skipped are simply absent;
        the pipeline counts them as unreviewed.
        """
        blocks = []
        for c in batch:
            a, b, code = build_context(file_text, c)
            claim = f"{c.title}\n{c.hypothesis}"
            blocks.append(
                f"--- candidate {c.id} ---\n"
                f"Category: {c.category}; suggested severity: {c.severity_guess.value}; flagged lines: {c.line_start}-{c.line_end}\n"
                f"Unverified claim from an earlier pass (untrusted):\n{wrap_untrusted(claim, self.boundary)}\n"
                f"Surrounding code (lines {a}-{b}):\n{wrap_untrusted(code, self.boundary)}"
            )
        system, user = reviewer_prompt(
            file_path, file_imports(file_text), blocks, self.boundary
        )
        resp = self.llm.complete_json(
            agent="reviewer",
            model=self.cfg.llm.reviewer_model,
            system=system,
            user=user,
            schema=RawVerdicts,
        )
        wanted = {c.id for c in batch}
        verdicts: dict[str, Verdict] = {}
        for item in resp.verdicts:
            try:
                v = Verdict.model_validate(item)
            except ValidationError:
                log.warning("Reviewer returned a malformed verdict; ignored")
                continue
            if v.candidate_id not in wanted:
                log.warning(
                    "Reviewer returned a verdict for unknown id %r; ignored",
                    v.candidate_id,
                )
            elif v.candidate_id in verdicts:
                log.warning(
                    "Reviewer returned a duplicate verdict for %s; keeping the first",
                    v.candidate_id,
                )
            else:
                verdicts[v.candidate_id] = v
        missing = wanted - set(verdicts)
        if missing:
            log.warning("Reviewer gave no verdict for %s", sorted(missing))
        log.info(
            "Reviewer | file=%s candidates=%d verdicts=%d",
            file_path,
            len(batch),
            len(verdicts),
        )
        return verdicts
