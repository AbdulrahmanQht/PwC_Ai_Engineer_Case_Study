import pytest

from repo_security_reviewer.llm_client import (
    DeepSeekClient,
    LLMAuthError,
    LLMMalformedOutput,
    LLMRequestError,
    LLMTimeout,
)
from repo_security_reviewer.schemas import RawCandidates
from tests.fakes import (
    FakeOpenAI,
    connection_error,
    ok,
    status_error,
    timeout_error,
)

VALID = '{"candidates": []}'
BAD_OUTPUTS = [
    "not json at all",
    "",
    '{"candidates": "oops"}',
    "[1, 2]",
]


def make_client(cfg, steps):
    fake = FakeOpenAI(steps)
    return DeepSeekClient(
        cfg.llm,
        cfg.limits,
        "test-key",
        client=fake,
    ), fake


def call(client):
    return client.complete_json(
        agent="investigator",
        model="test-model",
        system="system",
        user="user",
        schema=RawCandidates,
    )

# ------------------------------------------------------------------------------
# Malformed model output
def test_valid_json_is_parsed_with_one_request(cfg):
    client, fake = make_client(cfg, [ok(VALID)])
    assert call(client).candidates == []
    assert len(fake.requests) == 1


def test_json_inside_a_code_fence_is_accepted(cfg):
    client, fake = make_client(
        cfg,
        [ok("```json\n" + VALID + "\n```")],
    )
    assert call(client).candidates == []
    assert len(fake.requests) == 1


@pytest.mark.parametrize("bad", BAD_OUTPUTS)
def test_malformed_output_gets_one_repair_attempt_then_fails(cfg, bad):
    client, fake = make_client(cfg, [ok(bad), ok(bad)])
    with pytest.raises(LLMMalformedOutput):
        call(client)
    assert len(fake.requests) == 2
    assert client.calls_used == 2


@pytest.mark.parametrize("bad", BAD_OUTPUTS)
def test_repair_attempt_can_recover(cfg, bad):
    client, fake = make_client(cfg, [ok(bad), ok(VALID)])
    assert call(client).candidates == []
    assert len(fake.requests) == 2
    assert "invalid" in fake.requests[1]["messages"][-1]["content"]


def test_truncated_output_fails_without_a_repair_attempt(cfg):
    client, fake = make_client(
        cfg,
        [ok('{"candidates": [{"file_pa', finish_reason="length")],
    )
    with pytest.raises(LLMMalformedOutput):
        call(client)
    assert len(fake.requests) == 1

# ---------------------------------------------------------------------
# Timeouts and request failures
def test_timeout_after_all_retries(cfg):
    attempts = cfg.llm.max_retries + 1
    client, fake = make_client(
        cfg,
        [timeout_error() for _ in range(attempts)],
    )
    with pytest.raises(LLMTimeout):
        call(client)
    assert len(fake.requests) == attempts
    assert client.calls_used == attempts


def test_no_retries_when_max_retries_is_zero(make_cfg):
    cfg = make_cfg(llm={"max_retries": 0})
    client, fake = make_client(cfg, [timeout_error(), ok(VALID)])
    with pytest.raises(LLMTimeout):
        call(client)
    assert len(fake.requests) == 1


def test_timeout_then_success(cfg):
    client, fake = make_client(cfg, [timeout_error(), ok(VALID)])
    assert call(client).candidates == []
    assert len(fake.requests) == 2
    assert client.calls_used == 2


def test_connection_error_after_all_retries(cfg):
    attempts = cfg.llm.max_retries + 1
    client, fake = make_client(
        cfg,
        [connection_error() for _ in range(attempts)],
    )
    with pytest.raises(LLMRequestError) as info:
        call(client)
    assert not isinstance(info.value, (LLMTimeout, LLMAuthError))
    assert len(fake.requests) == attempts


@pytest.mark.parametrize("code", [429, 500, 503])
def test_retryable_status_then_success(cfg, code):
    client, fake = make_client(cfg, [status_error(code), ok(VALID)])
    assert call(client).candidates == []
    assert len(fake.requests) == 2


def test_server_errors_exhaust_retries(cfg):
    attempts = cfg.llm.max_retries + 1
    client, fake = make_client(
        cfg,
        [status_error(500) for _ in range(attempts)],
    )
    with pytest.raises(LLMRequestError) as info:
        call(client)
    assert not isinstance(info.value, LLMAuthError)
    assert len(fake.requests) == attempts


@pytest.mark.parametrize("code", [401, 402, 403])
def test_auth_errors_are_not_retried(cfg, code):
    client, fake = make_client(cfg, [status_error(code), ok(VALID)])
    with pytest.raises(LLMAuthError):
        call(client)
    assert len(fake.requests) == 1


def test_other_client_errors_are_not_retried(cfg):
    client, fake = make_client(cfg, [status_error(400), ok(VALID)])
    with pytest.raises(LLMRequestError) as info:
        call(client)
    assert not isinstance(info.value, LLMAuthError)
    assert len(fake.requests) == 1
