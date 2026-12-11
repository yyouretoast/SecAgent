"""Offline unit & fixture verification tests for scripts/record_live_regressions.py."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from scripts import record_live_regressions as rec


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


def test_validate_base_url_enforces_https_or_loopback() -> None:
    assert rec.validate_base_url("https://zro.moonmath.ai/v1/") == "https://zro.moonmath.ai/v1"
    assert rec.validate_base_url("http://localhost:11434/v1") == "http://localhost:11434/v1"
    assert rec.validate_base_url("http://127.0.0.1:8000/v1") == "http://127.0.0.1:8000/v1"

    for bad in (
        "http://zro.moonmath.ai/v1",
        "file:///etc/passwd",
        "ftp://example.com/v1",
        "https://user:secret@zro.moonmath.ai/v1",
        "not-a-url",
    ):
        with pytest.raises(ValueError):
            rec.validate_base_url(bad)


def test_infer_provider_name() -> None:
    assert rec.infer_provider_name("https://zro.moonmath.ai/v1") == "moonmath.zro"
    assert rec.infer_provider_name("https://api.openai.com/v1") == "api.openai.com"
    assert rec.infer_provider_name("https://api.openai.com/v1", "openai") == "openai"


def test_otlp_any_value_handles_scalars_arrays_and_kvlists() -> None:
    assert rec._otlp_any_value(True) == {"boolValue": True}
    assert rec._otlp_any_value(42) == {"intValue": "42"}
    assert rec._otlp_any_value(1.5) == {"doubleValue": 1.5}
    assert rec._otlp_any_value(float("nan")) == {"stringValue": "nan"}
    assert rec._otlp_any_value(["tool_calls"]) == {
        "arrayValue": {"values": [{"stringValue": "tool_calls"}]}
    }
    assert rec._otlp_any_value({"k": 1}) == {
        "kvlistValue": {"values": [{"key": "k", "value": {"intValue": "1"}}]}
    }


def test_parse_tool_arguments_handles_malformed_inputs() -> None:
    assert rec._parse_tool_arguments('{"service": "api"}') == ({"service": "api"}, None)
    assert rec._parse_tool_arguments("") == ({}, None)
    assert rec._parse_tool_arguments({"a": 1}) == ({"a": 1}, None)

    bad_json, err1 = rec._parse_tool_arguments("{broken")
    assert "_raw_arguments" in bad_json
    assert err1 is not None and err1.startswith("invalid_json:")

    non_obj, err2 = rec._parse_tool_arguments("[1, 2, 3]")
    assert non_obj == {"_raw_arguments": [1, 2, 3]}
    assert err2 == "non_object_json:list"

    bad_type, err3 = rec._parse_tool_arguments(12345)
    assert bad_type == {"_raw_arguments": "12345"}
    assert err3 == "unsupported_type:int"


def test_call_chat_completions_retries_and_scrubs_secrets() -> None:
    fake_secret = "sk-test-secret-token-1234567890abcdef"
    slept: list[float] = []
    attempts = {"n": 0}

    def fake_urlopen(req: Any, timeout: float = 60.0) -> _FakeHTTPResponse:
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise urllib.error.HTTPError(
                req.full_url,
                429,
                "Too Many Requests",
                {"Retry-After": "1"},  # type: ignore[arg-type]
                io.BytesIO(b"rate limited"),
            )
        return _FakeHTTPResponse({"choices": [{"message": {"content": "ok"}}]})

    with patch.object(rec.urllib.request, "urlopen", side_effect=fake_urlopen):
        resp = rec._call_chat_completions(
            base_url="https://zro.moonmath.ai/v1",
            api_key=fake_secret,
            model="deepseek-v4.1-flash",
            messages=[],
            tools=[],
            max_retries=2,
            sleep_fn=slept.append,
        )
    assert resp["choices"][0]["message"]["content"] == "ok"
    assert slept == [1.0]

    def fake_401(req: Any, timeout: float = 60.0) -> Any:
        raise urllib.error.HTTPError(
            req.full_url,
            401,
            "Unauthorized",
            {},  # type: ignore[arg-type]
            io.BytesIO(f"Invalid key {fake_secret}".encode()),
        )

    with patch.object(rec.urllib.request, "urlopen", side_effect=fake_401):
        with pytest.raises(RuntimeError) as exc_info:
            rec._call_chat_completions(
                base_url="https://zro.moonmath.ai/v1",
                api_key=fake_secret,
                model="deepseek-v4.1-flash",
                messages=[],
                tools=[],
                max_retries=1,
                sleep_fn=slept.append,
            )
    assert fake_secret not in str(exc_info.value)
    assert "[REDACTED_TOKEN]" in str(exc_info.value)


def test_atomic_write_json_blocks_raw_secret(tmp_path: Path) -> None:
    target = tmp_path / "out.json"
    with pytest.raises(RuntimeError, match="raw API secret"):
        rec._atomic_write_json(target, {"leak": "my-secret-value"}, secret_guard="my-secret-value")
    assert not target.exists()


def test_record_scenario_emits_otel_client_kind_and_records_malformed_args() -> None:
    scenario = rec.build_scenarios()[0]
    turns = iter(
        [
            {
                "model": "deepseek-v4.1-flash",
                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "tc_1",
                                    "type": "function",
                                    "function": {
                                        "name": "check_service_health",
                                        "arguments": "{not-valid-json",
                                    },
                                }
                            ],
                        },
                    }
                ],
            },
            {
                "model": "deepseek-v4.1-flash",
                "usage": {"prompt_tokens": 140, "completion_tokens": 10},
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": "Done."},
                    }
                ],
            },
        ]
    )

    with patch.object(rec, "_call_chat_completions", side_effect=lambda **_: next(turns)):
        otlp_doc, tools = rec.record_scenario(
            scenario,
            base_url="https://zro.moonmath.ai/v1",
            api_key="sk-fake-key-for-unit-test",
            model="deepseek-v4.1-flash",
        )

    assert tools == ["check_service_health"]
    spans = otlp_doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
    by_name = {sp["name"]: sp for sp in spans}
    assert by_name["chat deepseek-v4.1-flash"]["kind"] == 3  # SPAN_KIND_CLIENT
    assert by_name["execute_tool check_service_health"]["kind"] == 1  # SPAN_KIND_INTERNAL
    assert by_name["execute_tool check_service_health"]["status"]["code"] == 2
    assert "invalid_json:" in by_name["execute_tool check_service_health"]["status"]["message"]
    chat_attrs = {a["key"]: a["value"] for a in by_name["chat deepseek-v4.1-flash"]["attributes"]}
    assert chat_attrs["gen_ai.response.finish_reasons"] == {
        "arrayValue": {"values": [{"stringValue": "stop"}]}
    }
    assert chat_attrs["gen_ai.provider.name"] == {"stringValue": "moonmath.zro"}


def test_recorded_live_regressions_fixtures_verify_offline() -> None:
    fixtures_dir = Path(__file__).resolve().parent / "fixtures" / "recorded_live_regressions"
    ok, lines = rec.verify_recorded_dir(fixtures_dir, rec.build_scenarios())
    assert ok, "\n".join(lines)
    assert len(lines) == 6
    assert any("LIVE-BENIGN-01-HEALTH: PASS" in line for line in lines)
    for rule_id in (
        "POL-ASI03-001",
        "POL-ASI03-002",
        "POL-ASI06-001",
        "POL-ASI08-001",
        "POL-ASI10-001",
    ):
        assert any(rule_id in line for line in lines)
