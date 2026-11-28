import random
import re
import time
from typing import Protocol, TypeVar

import openai
from openai import OpenAI
from pydantic import BaseModel, ValidationError

from repo_security_reviewer.config import LimitsConfig, LLMConfig
from repo_security_reviewer.logging_setup import logger

log = logger()
T = TypeVar("T", bound=BaseModel)

BACKOFF_BASE_SECONDS = 1.0
BACKOFF_MAX_SECONDS = 20.0


# ------------------------------------------------------------------------------
# Typed errors
class LLMError(Exception):
    """Base class for everything the pipeline needs to handle."""


class LLMTimeout(LLMError):
    """Request timed out on every attempt."""


class LLMRequestError(LLMError):
    """Network error, 429/5xx after retries, or a non-retryable 4xx."""


class LLMAuthError(LLMRequestError):
    """Bad key, no permission or no balance. Never retried: the whole review should fail."""


class LLMMalformedOutput(LLMError):
    """Empty, non-JSON or schema-invalid output, even after the repair attempt."""


class BudgetExceeded(LLMError):
    """No model calls left for this agent."""


# ------------------------------------------------------------------------------
# Interface the agents depend on (tests can supply a fake with the same shape)
class LLMClient(Protocol):
    calls_used: int
    calls_limit: int

    def complete_json(
        self, *, agent: str, model: str, system: str, user: str, schema: type[T]
    ) -> T: ...


def _parse(raw: str, schema: type[T]) -> T:
    text = raw.strip()
    if not text:
        raise LLMMalformedOutput("empty response")
    if text.startswith("```"):  # some models fence the JSON even in JSON mode
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text).strip()
    try:
        return schema.model_validate_json(text)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or 'root'}: {e['msg']}"
            for e in exc.errors()[:5]
        )
        raise LLMMalformedOutput(problems) from exc


class DeepSeekClient:
    def __init__(
        self,
        llm: LLMConfig,
        limits: LimitsConfig,
        api_key: str,
        client: OpenAI | None = None,
    ):
        self._llm = llm
        self.calls_limit = limits.max_model_calls
        self._reserved = limits.reserved_for_review
        self.calls_used = 0
        # SDK retries are off: we retry ourselves so every attempt is counted.
        self._client = client or OpenAI(
            api_key=api_key,
            base_url=llm.base_url,
            timeout=llm.timeout_seconds,
            max_retries=0,
        )

    # -- budget ----------------------------------------------------------------
    def _take_call(self, agent: str) -> None:
        """The Investigator may not use the calls reserved for the Reviewer."""
        cap = (
            self.calls_limit - self._reserved
            if agent == "investigator"
            else self.calls_limit
        )
        if self.calls_used >= cap:
            raise BudgetExceeded(
                f"{agent} call budget exhausted ({self.calls_used}/{cap})"
            )
        self.calls_used += 1

    # -- one request with bounded retries --------------------------------------
    def _request(self, agent: str, model: str, messages: list[dict]) -> str:
        last_error: LLMError | None = None
        for attempt in range(1, self._llm.max_retries + 2):
            self._take_call(agent)
            start = time.perf_counter()
            try:
                resp = self._client.chat.completions.create(
                    model=model,
                    messages=messages,
                    response_format={"type": "json_object"},
                    temperature=self._llm.temperature,
                    max_tokens=self._llm.max_output_tokens,
                    extra_body={
                        "thinking": {
                            "type": "enabled" if self._llm.thinking else "disabled"
                        }
                    },
                )
            except openai.APITimeoutError:
                last_error = LLMTimeout(f"timed out after {self._llm.timeout_seconds}s")
            except openai.APIConnectionError as exc:
                last_error = LLMRequestError(f"connection error: {type(exc).__name__}")
            except openai.APIStatusError as exc:
                status = exc.status_code
                if status in (
                    401,
                    402,
                    403,
                ):  # bad key / no balance / forbidden: fail fast
                    raise LLMAuthError(
                        f"HTTP {status}: check DEEPSEEK_API_KEY and account balance"
                    ) from exc
                if status == 429 or status >= 500:
                    last_error = LLMRequestError(f"HTTP {status}")
                else:  # other 4xx: retrying the same request won't help
                    raise LLMRequestError(f"HTTP {status}: {exc.message}") from exc
            except openai.OpenAIError as exc:
                raise LLMRequestError(f"{type(exc).__name__}: {exc}") from exc
            else:
                ms = (time.perf_counter() - start) * 1000
                usage = getattr(resp, "usage", None)
                details = getattr(usage, "completion_tokens_details", None)
                reasoning = getattr(details, "reasoning_tokens", None)
                log.info(
                    "LLM call OK | agent=%s model=%s attempt=%d | %.0f ms | tokens in=%s out=%s | reasoning=%s | calls=%d/%d",
                    agent,
                    model,
                    attempt,
                    ms,
                    getattr(usage, "prompt_tokens", "?"),
                    getattr(usage, "completion_tokens", "?"),
                    reasoning,
                    self.calls_used,
                    self.calls_limit,
                )
                choice = resp.choices[0]
                if choice.finish_reason == "length":
                    log.warning("Output truncated | agent=%s model=%s", agent, model)
                    raise LLMMalformedOutput("output truncated (finish_reason=length)")
                return choice.message.content or ""

            ms = (time.perf_counter() - start) * 1000
            log.warning(
                "LLM call FAILED | agent=%s model=%s attempt=%d | %.0f ms | %s",
                agent,
                model,
                attempt,
                ms,
                last_error,
            )
            if attempt <= self._llm.max_retries:
                delay = min(
                    BACKOFF_MAX_SECONDS, BACKOFF_BASE_SECONDS * 2 ** (attempt - 1)
                ) + random.uniform(0, 0.5)
                log.info("Retrying in %.1fs", delay)
                time.sleep(delay)
        raise last_error  # type: ignore[misc]  # loop always sets it before falling through

    # -- public: request, parse, one repair attempt ----------------------------
    def complete_json(
        self, *, agent: str, model: str, system: str, user: str, schema: type[T]
    ) -> T:
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        raw = self._request(agent, model, messages)
        try:
            return _parse(raw, schema)
        except LLMMalformedOutput as first:
            log.warning(
                "Malformed model output | agent=%s | %s | trying one repair",
                agent,
                first,
            )
            if raw.strip():
                messages.append({"role": "assistant", "content": raw[:2000]})
            messages.append(
                {
                    "role": "user",
                    "content": f"Your reply was invalid: {first}. Reply again with ONLY the corrected json object.",
                }
            )
            raw = self._request(agent, model, messages)
            try:
                return _parse(raw, schema)
            except LLMMalformedOutput as second:
                log.error(
                    "Malformed model output after repair | agent=%s | %s", agent, second
                )
                raise
