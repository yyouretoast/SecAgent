"""Milestone A tests for the provider-neutral model boundary."""

from __future__ import annotations

import json

import httpx
import pytest

from secagent.generator.model_client import (
    ModelAuthenticationError,
    ModelClient,
    ModelConfigurationError,
    ModelNetworkError,
    ModelRateLimitError,
    ModelResponseError,
    ModelRuntimeConfig,
    OpenAICompatibleClient,
    resolve_model_id,
)


def _response(request: httpx.Request, status: int, payload: object) -> httpx.Response:
    return httpx.Response(status, json=payload, request=request)


def test_model_protocol_accepts_a_provider_neutral_fake():
    class FakeModel:
        def complete(self, *, system_prompt, user_prompt, model, temperature=0.0):
            return f"{model}:{temperature}:{system_prompt}:{user_prompt}"

    assert isinstance(FakeModel(), ModelClient)


def test_model_resolution_prefers_cli_then_environment():
    environment = {"SECAGENT_LLM_MODEL": "env-model"}
    assert resolve_model_id(" cli-model ", environ=environment) == "cli-model"
    assert resolve_model_id(None, environ=environment) == "env-model"
    with pytest.raises(ModelConfigurationError, match="--model or SECAGENT_LLM_MODEL"):
        resolve_model_id(None, environ={})


def test_runtime_config_uses_secagent_then_openai_fallbacks():
    config = ModelRuntimeConfig.from_env(
        {
            "OPENAI_API_KEY": "openai-key",
            "OPENAI_BASE_URL": "https://example.test/v1",
            "SECAGENT_LLM_MODEL": "any-model-id",
        }
    )
    assert config.api_key == "openai-key"
    assert config.base_url == "https://example.test/v1"
    assert config.model_id() == "any-model-id"

    preferred = ModelRuntimeConfig.from_env(
        {
            "SECAGENT_LLM_API_KEY": "secagent-key",
            "OPENAI_API_KEY": "openai-key",
            "SECAGENT_LLM_BASE_URL": "https://secagent.test/v1",
            "OPENAI_BASE_URL": "https://openai.test/v1",
        }
    )
    assert preferred.api_key == "secagent-key"
    assert preferred.base_url == "https://secagent.test/v1"


def test_openai_compatible_client_posts_expected_chat_completion_request():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _response(request, 200, {"choices": [{"message": {"content": '{"ok": true}'}}]})

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    client = OpenAICompatibleClient(
        api_key="secret-key",
        base_url="https://example.test/v1/",
        http_client=http_client,
    )
    assert (
        client.complete(
            system_prompt="system",
            user_prompt="user",
            model="any-model",
            temperature=0.0,
        )
        == '{"ok": true}'
    )
    assert seen[0].url == "https://example.test/v1/chat/completions"
    assert seen[0].headers["authorization"] == "Bearer secret-key"
    assert json.loads(seen[0].content) == {
        "model": "any-model",
        "messages": [
            {"role": "system", "content": "system"},
            {"role": "user", "content": "user"},
        ],
        "temperature": 0.0,
        "max_tokens": 16384,
        "response_format": {"type": "json_object"},
    }


@pytest.mark.parametrize("unsupported_status", [400, 422])
def test_client_retries_without_response_format_when_provider_rejects_it(
    unsupported_status: int,
):
    payloads: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        payloads.append(payload)
        if len(payloads) == 1:
            return _response(
                request,
                unsupported_status,
                {"error": {"message": "unsupported format"}},
            )
        return _response(request, 200, {"choices": [{"message": {"content": "{}"}}]})

    client = OpenAICompatibleClient(
        api_key=None,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )

    assert client.complete(system_prompt="", user_prompt="", model="m") == "{}"
    assert payloads[0]["response_format"] == {"type": "json_object"}
    assert "response_format" not in payloads[1]
    assert payloads[0]["max_tokens"] >= 4096


def test_client_honors_explicit_lower_max_tokens():
    seen: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return _response(request, 200, {"choices": [{"message": {"content": "{}"}}]})

    client = OpenAICompatibleClient(
        api_key=None,
        max_tokens=512,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    client.complete(system_prompt="", user_prompt="", model="m")
    assert seen[0]["max_tokens"] == 512


def test_runtime_config_reads_max_tokens_from_environment():
    config = ModelRuntimeConfig.from_env({"SECAGENT_LLM_MAX_TOKENS": "2048"})
    assert config.max_tokens == 2048


def test_client_rejects_truncated_or_empty_completion():
    def truncated(request: httpx.Request) -> httpx.Response:
        return _response(
            request,
            200,
            {"choices": [{"finish_reason": "length", "message": {"content": "{"}}]},
        )

    truncated_client = OpenAICompatibleClient(
        api_key=None,
        http_client=httpx.Client(transport=httpx.MockTransport(truncated)),
    )
    with pytest.raises(ModelResponseError, match="finish_reason='length'"):
        truncated_client.complete(system_prompt="", user_prompt="", model="m")

    def empty(request: httpx.Request) -> httpx.Response:
        return _response(request, 200, {"choices": [{"finish_reason": "stop", "message": {}}]})

    empty_client = OpenAICompatibleClient(
        api_key=None,
        http_client=httpx.Client(transport=httpx.MockTransport(empty)),
    )
    with pytest.raises(ModelResponseError, match="text content"):
        empty_client.complete(system_prompt="", user_prompt="", model="m")


def test_client_retries_429_with_bounded_exponential_backoff():
    calls = 0
    delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls < 3:
            return _response(request, 429, {"error": {"message": "not exposed"}})
        return _response(request, 200, {"choices": [{"message": {"content": "done"}}]})

    client = OpenAICompatibleClient(
        api_key=None,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
        backoff_seconds=0.25,
        sleep=delays.append,
    )
    assert client.complete(system_prompt="", user_prompt="", model="m") == "done"
    assert calls == 3
    assert delays == [0.25, 0.5]


def test_client_raises_typed_errors_without_exposing_api_key():
    secret = "sk-do-not-leak"

    def auth_handler(request: httpx.Request) -> httpx.Response:
        return _response(request, 401, {"error": {"message": secret}})

    auth_client = OpenAICompatibleClient(
        api_key=secret,
        http_client=httpx.Client(transport=httpx.MockTransport(auth_handler)),
    )
    with pytest.raises(ModelAuthenticationError) as auth_error:
        auth_client.complete(system_prompt="", user_prompt="", model="m")
    assert secret not in str(auth_error.value)

    def rate_handler(request: httpx.Request) -> httpx.Response:
        return _response(request, 429, {"error": {"message": secret}})

    rate_client = OpenAICompatibleClient(
        api_key=secret,
        max_retries=1,
        sleep=lambda _: None,
        http_client=httpx.Client(transport=httpx.MockTransport(rate_handler)),
    )
    with pytest.raises(ModelRateLimitError) as rate_error:
        rate_client.complete(system_prompt="", user_prompt="", model="m")
    assert secret not in str(rate_error.value)


def test_client_maps_network_failures_to_typed_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("private detail", request=request)

    client = OpenAICompatibleClient(
        api_key=None,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(ModelNetworkError, match=r"before receiving.*ConnectError: private detail"):
        client.complete(system_prompt="", user_prompt="", model="m")


def test_network_diagnostics_redact_api_key():
    secret = "secret-api-key"

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"failed with {secret}", request=request)

    client = OpenAICompatibleClient(
        api_key=secret,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(ModelNetworkError) as error:
        client.complete(system_prompt="", user_prompt="", model="m")

    message = str(error.value)
    assert "ConnectError" in message
    assert "[REDACTED]" in message
    assert secret not in message
