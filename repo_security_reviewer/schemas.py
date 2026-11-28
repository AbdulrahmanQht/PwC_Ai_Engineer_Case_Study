from enum import StrEnum

from pydantic import BaseModel, Field, model_validator

# Enums
class Status(StrEnum):
    COMPLETED = "completed"
    INCOMPLETE = "incomplete"
    FAILED = "failed"

class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

class VerdictType(StrEnum):
    CONFIRMED = "confirmed"
    REJECTED = "rejected"

# ------------------------------------------------------------------------------
# Shared: 1-indexed (Starts at 1 not 0)
class _LineRange(BaseModel):
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)

    @model_validator(mode="after")
    def _end_not_before_start(self):
        if self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start")
        return self

# ------------------------------------------------------------------------------
# Investigator output
class Candidate(_LineRange):
    """A possible issue. Evidence fields are checked later by validation.py."""

    id: str = ""  # assigned by our code after parsing, never by the model
    file_path: str = Field(min_length=1)
    quote: str
    category: str = Field(min_length=1)  # checked against the config list at runtime
    title: str = Field(min_length=1, max_length=200)
    hypothesis: str = Field(min_length=1, max_length=800)
    severity_guess: Severity


class InvestigatorResponse(BaseModel):
    candidates: list[Candidate] = []


class RawCandidates(BaseModel):
    candidates: list[dict] = []

# ------------------------------------------------------------------------------

# Reviewer output (no file/line/quote fields: evidence can't be altered)
class Verdict(BaseModel):
    candidate_id: str = Field(min_length=1)
    verdict: VerdictType
    severity: Severity | None = None
    confidence: Confidence | None = None
    explanation: str = Field(default="", max_length=1500, description="Why the code is a security risk")
    remediation: str = Field(default="", max_length=800)
    reject_reason: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def _required_fields_per_verdict(self):
        if self.verdict == "confirmed":
            missing = [
                name
                for name in ("severity", "confidence", "explanation", "remediation")
                if not getattr(self, name)
            ]
            if missing:
                raise ValueError(f"confirmed verdict is missing: {', '.join(missing)}")
        elif not self.reject_reason:
            raise ValueError("rejected verdict needs a reject_reason")
        return self


class ReviewerResponse(BaseModel):
    verdicts: list[Verdict] = []


class RawVerdicts(BaseModel):
    verdicts: list[dict] = []

# ------------------------------------------------------------------------------
# Report
class Finding(_LineRange):
    id: str
    title: str
    severity: Severity
    category: str
    file_path: str
    quote: str
    explanation: str = Field(min_length=1)
    remediation: str = Field(min_length=1)
    confidence: Confidence


class SkippedFile(BaseModel):
    path: str
    reason: str


class Coverage(BaseModel):
    files_discovered: int = Field(default=0, ge=0)
    files_reviewable: int = Field(default=0, ge=0)
    files_reviewed: int = Field(default=0, ge=0)
    skipped_files: list[SkippedFile] = []
    skipped_counts: dict[str, int] = {}  # exact counts by reason

    chunks_planned: int = Field(default=0, ge=0)
    chunks_completed: int = Field(default=0, ge=0)
    chunks_failed: int = Field(default=0, ge=0)

    model_calls_used: int = Field(default=0, ge=0)
    model_calls_limit: int = Field(default=0, ge=0)
    limits_reached: list[str] = []

    candidates_found: int = Field(default=0, ge=0)
    candidates_rejected_by_validator: dict[str, int] = {}  # reason code -> count
    candidates_rejected_by_reviewer: int = Field(default=0, ge=0)
    candidates_unreviewed: int = Field(default=0, ge=0)


class ReportError(BaseModel):
    code: str  # e.g. REPO_NOT_FOUND_OR_PRIVATE, NO_REVIEWABLE_FILES
    message: str


class Report(BaseModel):
    schema_version: str = "1.0"
    repository_url: str
    commit_sha: str | None = None
    status: Status
    error: ReportError | None = None
    findings: list[Finding] = []
    coverage: Coverage = Coverage()
    incomplete_reasons: list[str] = []
    limitations: list[str] = []

    @model_validator(mode="after")
    def _status_rules(self):
        if self.status == Status.COMPLETED:
            if not self.commit_sha:
                raise ValueError("completed report needs commit_sha")
            if self.error or self.incomplete_reasons:
                raise ValueError(
                    "completed report cannot have an error or incomplete_reasons"
                )
        elif self.status == Status.INCOMPLETE:
            if not self.commit_sha:
                raise ValueError("incomplete report needs commit_sha")
            if not self.incomplete_reasons:
                raise ValueError(
                    "incomplete report needs at least one incomplete_reason"
                )
            if self.error:
                raise ValueError("incomplete report cannot have an error (use failed)")
        else:  # FAILED
            if not self.error:
                raise ValueError("failed report needs an error")
            if self.findings:
                raise ValueError("failed report cannot contain findings")
        return self
