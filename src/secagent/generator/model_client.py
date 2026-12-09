"""Provider-neutral model protocol and OpenAI-compatible HTTP adapter.

The generator depends on the small :class:`ModelClient` protocol rather than a
provider SDK.  The HTTP implementation is deliberately kept separate from the
MAESTRO orchestration so tests can inject deterministic fake clients.
"""

from __future__ import annotations

import math
import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

import httpx

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_RETRIES = 2
DEFAULT_BACKOFF_SECONDS = 0.5
DEFAULT_MAX_BACKOFF_SECONDS = 8.0
DEFAULT_MAX_TOKENS = 16384


class ModelClientError(RuntimeError):
    """Base class for model configuration, transport, and response errors."""


class ModelConfigurationError(ModelClientError):
    """Raised when the model runtime configuration is incomplete or invalid."""


class ModelAuthenticationError(ModelClientError):
    """Raised when the provider rejects authentication or authorization."""


class ModelRateLimitError(ModelClientError):
    """Raised when a provider rate limit remains after bounded retries."""


class ModelNetworkError(ModelClientError):
    """Raised when the provider cannot be reached."""


class ModelResponseError(ModelClientError):
    """Raised when a provider response is not a usable chat completion."""


@runtime_checkable
class ModelClient(Protocol):
    """Minimal model boundary used by the MAESTRO generation pipeline."""

    def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        model: str,
        temperature: float = 0.0,
    ) -> str:
        """Return the model's textual completion."""


def _env_value(environ: Mapping[str, str], *names: str) -> str | None:
    for name in names:
        value = environ.get(name, "").strip()
        if value:
            return value
    return None


def resolve_model_id(cli_model: str | None, *, environ: Mapping[str, str] | None = None) -> str:
    """Resolve a model ID using CLI-over-environment precedence.

    Provider-specific allowlists are intentionally not applied.  The selected
    model is validated only as a non-empty identifier; the provider decides
    whether it supports that identifier when the request is made.
    """

    env = os.environ if environ is None else environ
    selected = (
        cli_model.strip()
        if cli_model and cli_model.strip()
        else _env_value(env, "SECAGENT_LLM_MODEL")
    )
    if not selected:
        raise ModelConfigurationError(
            "No model configured. Set --model or SECAGENT_LLM_MODEL before generating "
            "a MAESTRO scenario suite."
        )
    return selected


@dataclass(frozen=True)
class ModelRuntimeConfig:
    """Environment-derived settings for the default model adapter."""

    api_key: str | None
    base_url: str = DEFAULT_BASE_URL
    model: str | None = None
    max_tokens: int = DEFAULT_MAX_TOKENS

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> ModelRuntimeConfig:
        env = os.environ if environ is None else environ
        raw_max_tokens = _env_value(env, "SECAGENT_LLM_MAX_TOKENS")
        max_tokens = DEFAULT_MAX_TOKENS
        if raw_max_tokens is not None:
            try:
                max_tokens = int(raw_max_tokens)
            except ValueError as exc:
                raise ModelConfigurationError(
                    "SECAGENT_LLM_MAX_TOKENS must be a positive integer."
                ) from exc
            if max_tokens <= 0:
                raise ModelConfigurationError("SECAGENT_LLM_MAX_TOKENS must be a positive integer.")
        return cls(
            api_key=_env_value(env, "SECAGENT_LLM_API_KEY", "OPENAI_API_KEY"),
            base_url=_env_value(env, "SECAGENT_LLM_BASE_URL", "OPENAI_BASE_URL")
            or DEFAULT_BASE_URL,
            model=_env_value(env, "SECAGENT_LLM_MODEL"),
            max_tokens=max_tokens,
        )

    def model_id(self, cli_model: str | None = None) -> str:
        """Resolve ``cli_model`` over this configuration's environment model."""

        if cli_model and cli_model.strip():
            return cli_model.strip()
        if self.model:
            return self.model
        raise ModelConfigurationError(
            "No model configured. Set --model or SECAGENT_LLM_MODEL before generating "
            "a MAESTRO scenario suite."
        )


class OpenAICompatibleClient:
    """Small synchronous client for OpenAI-compatible ``chat/completions`` APIs.

    The client retries only transient HTTP 429 and 5xx responses.  Retry count
    and backoff are bounded, and provider response bodies are never included in
    raised errors so credentials or provider-specific payloads cannot leak.
    """

    def __init__(
        self,
        *,
        api_key: str | None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        backoff_seconds: float = DEFAULT_BACKOFF_SECONDS,
        max_backoff_seconds: float = DEFAULT_MAX_BACKOFF_SECONDS,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        http_client: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if timeout <= 0 or not math.isfinite(timeout):
            raise ValueError("timeout must be a finite value greater than zero")
        if max_retries < 0:
            raise ValueError("max_retries must be zero or greater")
        if backoff_seconds < 0 or not math.isfinite(backoff_seconds):
            raise ValueError("backoff_seconds must be finite and non-negative")
        if max_backoff_seconds < 0 or not math.isfinite(max_backoff_seconds):
            raise ValueError("max_backoff_seconds must be finite and non-negative")
        if max_tokens <= 0:
            raise ValueError("max_tokens must be greater than zero")

        normalized_base_url = base_url.strip().rstrip("/")
        if not normalized_base_url:
            raise ValueError("base_url must not be empty")

        self.api_key = api_key.strip() if api_key and api_key.strip() else None
        self.base_url = normalized_base_url
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_seconds = backoff_seconds
        self.max_backoff_seconds = max_backoff_seconds
        self.max_tokens = max_tokens
        self.last_finish_reason: str | None = None
        self._sleep = sleep
        self._http_client = http_client or httpx.Client()
        self._owns_http_client = http_client is None

    @classmethod
    def from_env(
        cls,
        *,
        environ: Mapping[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        max_tokens: int | None = None,
        **kwargs: Any,
    ) -> OpenAICompatibleClient:
        """Build the default adapter from the documented environment variables."""

        config = ModelRuntimeConfig.from_env(environ)
        return cls(
            api_key=config.api_key,
            base_url=config.base_url,
            timeout=timeout,
            max_retries=max_retries,
            max_tokens=config.max_tokens if max_tokens is None else max_tokens,
            **kwargs,
        )

    def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        model: str,
        temperature: float = 0.0,
    ) -> str:
        """Request one completion and return its message content."""

        selected_model = model.strip() if model and model.strip() else ""
        if not selected_model:
            raise ModelConfigurationError("model must be a non-empty model identifier")
        if not math.isfinite(temperature):
            raise ValueError("temperature must be finite")

        self.last_finish_reason = None
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = {
            "model": selected_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "max_tokens": self.max_tokens,
            "response_format": {"type": "json_object"},
        }
        url = f"{self.base_url}/chat/completions"
        response_format_enabled = True

        for attempt in range(self.max_retries + 1):
            try:
                response = self._http_client.post(
                    url,
                    headers=headers,
                    json=(
                        payload
                        if response_format_enabled
                        else self._without_response_format(payload)
                    ),
                    timeout=self.timeout,
                )
            except httpx.RequestError as exc:
                raise ModelNetworkError(self._request_error_message(exc)) from exc

            status = response.status_code
            if status in (400, 422) and response_format_enabled:
                response_format_enabled = False
                try:
                    response = self._http_client.post(
                        url,
                        headers=headers,
                        json=self._without_response_format(payload),
                        timeout=self.timeout,
                    )
                except httpx.RequestError as exc:
                    raise ModelNetworkError(self._request_error_message(exc)) from exc
                status = response.status_code
            if status in (401, 403):
                raise ModelAuthenticationError(
                    f"Model provider rejected authentication (HTTP {status})."
                )
            if status == 429:
                if attempt < self.max_retries:
                    self._wait(attempt)
                    continue
                raise ModelRateLimitError(
                    f"Model provider rate limit persisted after {attempt + 1} attempts (HTTP 429)."
                )
            if 500 <= status <= 599:
                if attempt < self.max_retries:
                    self._wait(attempt)
                    continue
                raise ModelNetworkError(
                    f"Model provider returned a server error after {attempt + 1} attempts "
                    f"(HTTP {status})."
                )
            if status >= 400:
                raise ModelResponseError(f"Model provider rejected the request (HTTP {status}).")

            return self._completion_content(response)

        raise AssertionError("retry loop must return or raise")

    @staticmethod
    def _without_response_format(payload: Mapping[str, Any]) -> dict[str, Any]:
        fallback = dict(payload)
        fallback.pop("response_format", None)
        return fallback

    def _request_error_message(self, exc: httpx.RequestError) -> str:
        """Return safe transport diagnostics without exposing credentials."""

        detail = " ".join(str(exc).split())
        if self.api_key:
            detail = detail.replace(self.api_key, "[REDACTED]")
        if not detail:
            detail = "no additional provider detail"
        return (
            "Model provider request failed before receiving a response "
            f"({type(exc).__name__}: {detail})."
        )

    def _wait(self, attempt: int) -> None:
        delay = min(self.backoff_seconds * (2**attempt), self.max_backoff_seconds)
        self._sleep(delay)

    def _completion_content(self, response: httpx.Response) -> str:
        try:
            body = response.json()
        except ValueError as exc:
            raise ModelResponseError("Model provider returned invalid JSON.") from exc

        if not isinstance(body, dict):
            raise ModelResponseError("Model provider returned an invalid completion payload.")
        choices = body.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise ModelResponseError("Model provider response did not contain a completion choice.")
        choice = choices[0]
        self.last_finish_reason = choice.get("finish_reason")
        if self.last_finish_reason == "length":
            raise ModelResponseError(
                "Model provider truncated the completion (finish_reason='length'); "
                "increase SECAGENT_LLM_MAX_TOKENS or --max-tokens."
            )
        message = choice.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise ModelResponseError("Model provider response did not contain text content.")
        return content

    def close(self) -> None:
        """Close the internally-created HTTP client."""

        if self._owns_http_client:
            self._http_client.close()

    def __enter__(self) -> OpenAICompatibleClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_BACKOFF_SECONDS",
    "DEFAULT_MAX_BACKOFF_SECONDS",
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_MAX_TOKENS",
    "DEFAULT_TIMEOUT_SECONDS",
    "ModelAuthenticationError",
    "ModelClient",
    "ModelClientError",
    "ModelConfigurationError",
    "ModelNetworkError",
    "ModelRateLimitError",
    "ModelResponseError",
    "ModelRuntimeConfig",
    "OpenAICompatibleClient",
    "resolve_model_id",
]
