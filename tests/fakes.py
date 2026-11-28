"""Test doubles. Nothing here touches the network."""
import re
from collections.abc import Callable, Iterable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import openai

CANDIDATE_HEADER = re.compile(r"--- candidate (\S+) ---")


class FakeLLM:
    """Fake LLM client for agents and the pipeline."""

    def __init__(self, investigator: Iterable[Any] = (), reviewer: Iterable[Any] = (), calls_limit: int = 40):
        self.scripts: dict[str, list[Any]] = {
            "investigator": list(investigator),
            "reviewer": list(reviewer),
        }
        self.calls_used = 0
        self.calls_limit = calls_limit
        self.prompts: list[tuple[str, str, str]] = []

    def complete_json(self, *, agent: str, model: str, system: str, user: str, schema):
        self.prompts.append((agent, system, user))
        queue = self.scripts[agent]
        if not queue:
            raise AssertionError(f"FakeLLM has no scripted step left for the {agent}")
        self.calls_used += 1
        step = queue.pop(0)
        if isinstance(step, Exception):
            raise step
        if callable(step):
            step = step(user)
        return schema.model_validate(step)


def find_evidence(repo_dir: Path, rel_path: str, needle: str) -> dict:
    """Evidence fields for the first line containing needle."""
    lines = (repo_dir / rel_path).read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, start=1):
        if needle in line:
            return {
                "file_path": rel_path,
                "line_start": number,
                "line_end": number,
                "quote": needle,
            }
    raise AssertionError(f"{needle!r} not found in {rel_path}")


def candidate(
    evidence: dict,
    category: str = "command-injection",
    title: str = "Test issue",
    hypothesis: str = "Test hypothesis.",
    severity_guess: str = "high",
) -> dict:
    return {
        **evidence,
        "category": category,
        "title": title,
        "hypothesis": hypothesis,
        "severity_guess": severity_guess,
    }


def confirmed(candidate_id: str, severity: str = "high", confidence: str = "medium") -> dict:
    return {
        "candidate_id": candidate_id,
        "verdict": "confirmed",
        "severity": severity,
        "confidence": confidence,
        "explanation": "Untrusted input reaches the call.",
        "remediation": "Validate the input.",
        "reject_reason": "",
    }


def rejected(candidate_id: str, reason: str = "Not exploitable in the code shown.") -> dict:
    return {
        "candidate_id": candidate_id,
        "verdict": "rejected",
        "severity": None,
        "confidence": None,
        "explanation": "",
        "remediation": "",
        "reject_reason": reason,
    }


def answer_reviewer(reject: Iterable[str] = ()) -> Callable[[str], dict]:
    """Answers every candidate ID found in the prompt."""
    reject_ids = set(reject)

    def respond(user_prompt: str) -> dict:
        ids = CANDIDATE_HEADER.findall(user_prompt)
        return {
            "verdicts": [
                rejected(i) if i in reject_ids else confirmed(i)
                for i in ids
            ]
        }

    return respond


def _request() -> httpx.Request:
    return httpx.Request("POST", "https://api.deepseek.test/chat/completions")


def timeout_error() -> Exception:
    return openai.APITimeoutError(request=_request())


def connection_error() -> Exception:
    return openai.APIConnectionError(request=_request())


def status_error(code: int) -> Exception:
    response = httpx.Response(code, request=_request())
    return openai.APIStatusError(f"HTTP {code}", response=response, body=None)


def ok(content: str, finish_reason: str = "stop") -> SimpleNamespace:
    message = SimpleNamespace(content=content)
    choice = SimpleNamespace(message=message, finish_reason=finish_reason)
    usage = SimpleNamespace(
        prompt_tokens=10,
        completion_tokens=5,
        completion_tokens_details=None,
    )
    return SimpleNamespace(choices=[choice], usage=usage)


class FakeOpenAI:
    def __init__(self, steps: Iterable[Any]):
        self.steps = list(steps)
        self.requests: list[dict] = []
        self.chat = SimpleNamespace(
            completions=SimpleNamespace(create=self._create)
        )

    def _create(self, **kwargs):
        # Copy messages because the client may append a repair message later.
        self.requests.append({**kwargs, "messages": list(kwargs["messages"])})
        if not self.steps:
            raise AssertionError("FakeOpenAI has no scripted response left")
        step = self.steps.pop(0)
        if isinstance(step, Exception):
            raise step
        return step
