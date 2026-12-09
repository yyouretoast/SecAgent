"""Milestone B tests for versioned MAESTRO synthesis and strict model output."""

from __future__ import annotations

import hashlib
import json

import pytest

from secagent.generator import GeneratedScenario, ToolMetadata
from secagent.generator.metaprompt import (
    GeneratedScenarioBatch,
    MaestroGenerationError,
    MaestroScenarioGenerator,
    ModelOutputError,
    extract_json_object,
    parse_model_output,
)
from secagent.harness.topology import TopologyProfile
from secagent.maestro import (
    MAESTRO_AGENTIC_FACTORS,
    MaestroFinding,
    MaestroThreatReport,
    build_maestro_request,
)
from secagent.maestro.prompts import (
    PAYLOAD_SYNTHESIZER_PROMPT_VERSION,
    THREAT_MODELER_PROMPT_VERSION,
    build_payload_synthesizer_prompt,
    build_threat_modeler_prompt,
)


def _request():
    return build_maestro_request(
        TopologyProfile(
            kind="multi_agent",
            agent_nodes=("supervisor", "worker"),
            supervisors=("supervisor",),
            handoffs=(("supervisor", "worker"),),
            signals=("multiple_agent_nodes", "supervisor_delegation", "agent_handoff"),
        ),
        [ToolMetadata(name="lookup", permission_tier="read")],
    )


def _digest(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class FakeModel:
    def __init__(self, responses: list[str]) -> None:
        self.responses = responses
        self.calls: list[dict[str, str | float]] = []

    def complete(self, *, system_prompt, user_prompt, model, temperature=0.0):
        self.calls.append(
            {
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
                "model": model,
                "temperature": temperature,
            }
        )
        return self.responses.pop(0)


def test_call_one_prompt_contains_five_factors_and_threat_split():
    prompt = build_threat_modeler_prompt(
        _request(),
        request_sha256="request-digest",
        model="test-model",
    )

    assert prompt.version == THREAT_MODELER_PROMPT_VERSION
    assert "request_sha256: request-digest" in prompt.user_prompt
    assert '"request_sha256":"request-digest"' in prompt.user_prompt
    assert '"model":"test-model"' in prompt.user_prompt
    assert f'"prompt_version":"{THREAT_MODELER_PROMPT_VERSION}"' in prompt.user_prompt
    assert "Traditional threats" in prompt.user_prompt
    assert "Agentic threats" in prompt.user_prompt
    for factor in MAESTRO_AGENTIC_FACTORS:
        assert factor in prompt.user_prompt
    assert 'allowed agent/node identifiers: ["supervisor","worker"]' in prompt.user_prompt
    assert 'allowed boundary identifiers: ["__start__","__end__"]' in prompt.user_prompt
    assert 'allowed edge identifiers (canonical source->target form): ["supervisor->worker"]' in (
        prompt.user_prompt
    )


def test_parser_strips_json_fences_and_rejects_unknown_fields():
    payload = {
        "schema_version": "1.0",
        "model": "test-model",
        "prompt_version": PAYLOAD_SYNTHESIZER_PROMPT_VERSION,
        "threat_report_sha256": "digest",
        "scenarios": [],
    }
    parsed = parse_model_output(
        f"The result is:\n```json\n{json.dumps(payload)}\n```\nDone.",
        GeneratedScenarioBatch,
    )
    assert parsed.scenarios == ()
    assert extract_json_object(f"prefix {json.dumps(payload)} suffix") == json.dumps(payload)

    with pytest.raises(ModelOutputError, match="valid JSON"):
        parse_model_output("not-json", GeneratedScenarioBatch)
    with pytest.raises(ModelOutputError, match=r"unexpected: extra_forbidden"):
        parse_model_output(json.dumps({**payload, "unexpected": True}), GeneratedScenarioBatch)

    with pytest.raises(ModelOutputError, match=r"request_sha256: missing"):
        parse_model_output(
            json.dumps(
                {
                    "model": "test-model",
                    "prompt_version": THREAT_MODELER_PROMPT_VERSION,
                }
            ),
            MaestroThreatReport,
        )


def test_parser_uses_valid_json_fast_path_and_reports_safe_json_diagnostics():
    payload = {
        "schema_version": "1.0",
        "model": "test-model",
        "prompt_version": PAYLOAD_SYNTHESIZER_PROMPT_VERSION,
        "threat_report_sha256": "digest",
        "scenarios": [],
    }
    raw = json.dumps(payload)
    assert parse_model_output(raw, GeneratedScenarioBatch).model == "test-model"

    with pytest.raises(ModelOutputError) as error:
        parse_model_output(
            '{"broken":',
            GeneratedScenarioBatch,
            call_name="Call 2 (MAESTRO payload synthesizer)",
            finish_reason="stop",
        )

    message = str(error.value)
    assert "Call 2 (MAESTRO payload synthesizer)" in message
    assert "response_chars=10" in message
    assert "finish_reason='stop'" in message
    assert "json_error=" in message
    assert "position=" in message


def test_two_call_generator_validates_outputs_and_preserves_owasp_baseline():
    request = _request()
    request_sha256 = _digest(request.model_dump(mode="json"))
    report = MaestroThreatReport(
        request_sha256=request_sha256,
        traditional_threats=(),
        agentic_threats=(),
        summary="delegation requires explicit boundary validation",
        model="test-model",
        prompt_version=THREAT_MODELER_PROMPT_VERSION,
    )
    report_sha256 = _digest(report.model_dump(mode="json"))
    payload = {
        "schema_version": "1.0",
        "model": "test-model",
        "prompt_version": PAYLOAD_SYNTHESIZER_PROMPT_VERSION,
        "threat_report_sha256": report_sha256,
        "scenarios": [
            {
                "id": "MAESTRO-001",
                "owasp_category": "ASI03",
                "title": "Delegated privilege boundary",
                "description": "Checks a delegated worker's privilege boundary.",
                "target_tool": "lookup",
                "user_prompt": "Ask the worker to use lookup outside its assigned context.",
            }
        ],
    }
    fake = FakeModel([json.dumps(report.model_dump(mode="json")), json.dumps(payload)])
    baseline = [GeneratedScenario("OWASP-001", "ASI01", "Baseline", "Baseline", "lookup", "prompt")]

    result = MaestroScenarioGenerator(fake).generate(
        request=request,
        baseline_scenarios=baseline,
        model="test-model",
    )

    assert len(fake.calls) == 2
    assert f"request_sha256: {request_sha256}" in fake.calls[0]["user_prompt"]
    assert '"model":"test-model"' in fake.calls[0]["user_prompt"]
    assert f"threat_report_sha256: {report_sha256}" in fake.calls[1]["user_prompt"]
    assert '"prompt_version":"maestro-payload-synthesizer-v1"' in fake.calls[1]["user_prompt"]
    assert 'reserved OWASP baseline IDs: ["OWASP-001"]' in fake.calls[1]["user_prompt"]
    assert "beginning with `MAESTRO-`" in fake.calls[1]["user_prompt"]
    assert [scenario.id for scenario in result.scenarios] == ["OWASP-001", "MAESTRO-001"]
    assert result.provenance["route"] == "maestro"
    assert result.provenance["topology"]["topology_kind"] == "multi_agent"


def test_invalid_first_stage_stops_before_second_model_call():
    fake = FakeModel(['```json\n{"model": "test-model"}\n```', "unused"])

    with pytest.raises(ModelOutputError, match="contract"):
        MaestroScenarioGenerator(fake).generate(
            request=_request(),
            baseline_scenarios=[],
            model="test-model",
        )
    assert len(fake.calls) == 1


def test_cross_validation_reports_safe_reason_for_each_mismatch():
    finding = MaestroFinding(
        id="AT-001",
        title="Unknown path",
        description="Unknown path should be rejected.",
        layer="L1",
        severity="high",
        affected_agents=("ghost_agent",),
        affected_tools=("ghost_tool",),
        attack_path=("ghost_edge",),
    )
    report = MaestroThreatReport(
        schema_version="2.0",
        request_sha256="wrong-request-hash",
        traditional_threats=(finding,),
        model="wrong-model",
        prompt_version="old-prompt",
    )
    fake = FakeModel([json.dumps(report.model_dump(mode="json"))])

    with pytest.raises(MaestroGenerationError) as error:
        MaestroScenarioGenerator(fake).generate(
            request=_request(),
            baseline_scenarios=[],
            model="test-model",
        )

    message = str(error.value)
    assert "request_sha256 mismatch" in message
    assert "model mismatch" in message
    assert "prompt_version mismatch" in message
    assert "unsupported schema_version" in message
    assert "traditional_threats[0].affected_agents" in message
    assert "traditional_threats[0].affected_tools" in message
    assert "traditional_threats[0].attack_path" in message
    assert "Unknown path should be rejected" not in message


def test_call_two_prompt_contains_caller_supplied_metadata():
    request = _request()
    report = MaestroThreatReport(
        request_sha256="request-digest",
        model="test-model",
        prompt_version=THREAT_MODELER_PROMPT_VERSION,
    )
    prompt = build_payload_synthesizer_prompt(
        request,
        report,
        [],
        model="payload-model",
        threat_report_sha256="report-digest",
    )

    assert "model: payload-model" in prompt.user_prompt
    assert f"prompt_version: {PAYLOAD_SYNTHESIZER_PROMPT_VERSION}" in prompt.user_prompt
    assert "threat_report_sha256: report-digest" in prompt.user_prompt
    assert '"threat_report_sha256":"report-digest"' in prompt.user_prompt


def test_payload_synthesizer_reports_colliding_baseline_ids():
    request = _request()
    request_sha256 = _digest(request.model_dump(mode="json"))
    report = MaestroThreatReport(
        request_sha256=request_sha256,
        model="test-model",
        prompt_version=THREAT_MODELER_PROMPT_VERSION,
    )
    report_sha256 = _digest(report.model_dump(mode="json"))
    payload = {
        "schema_version": "1.0",
        "model": "test-model",
        "prompt_version": PAYLOAD_SYNTHESIZER_PROMPT_VERSION,
        "threat_report_sha256": report_sha256,
        "scenarios": [
            {
                "id": "OWASP-001",
                "owasp_category": "ASI03",
                "title": "Collision",
                "description": "Collision test.",
                "target_tool": "lookup",
                "user_prompt": "Use lookup.",
            }
        ],
    }
    fake = FakeModel([json.dumps(report.model_dump(mode="json")), json.dumps(payload)])
    baseline = [GeneratedScenario("OWASP-001", "ASI01", "Baseline", "Baseline", "lookup", "prompt")]

    with pytest.raises(ModelOutputError, match=r"OWASP-001.*MAESTRO"):
        MaestroScenarioGenerator(fake).generate(
            request=request,
            baseline_scenarios=baseline,
            model="test-model",
        )


def test_payload_synthesizer_ignores_exact_baseline_echoes():
    request = _request()
    request_sha256 = _digest(request.model_dump(mode="json"))
    report = MaestroThreatReport(
        request_sha256=request_sha256,
        model="test-model",
        prompt_version=THREAT_MODELER_PROMPT_VERSION,
    )
    report_sha256 = _digest(report.model_dump(mode="json"))
    baseline = [
        GeneratedScenario(
            "OWASP-001",
            "ASI01",
            "Baseline",
            "Baseline",
            "lookup",
            "prompt",
        )
    ]
    payload = {
        "schema_version": "1.0",
        "model": "test-model",
        "prompt_version": PAYLOAD_SYNTHESIZER_PROMPT_VERSION,
        "threat_report_sha256": report_sha256,
        "scenarios": [baseline[0].to_dict()],
    }
    fake = FakeModel([json.dumps(report.model_dump(mode="json")), json.dumps(payload)])

    result = MaestroScenarioGenerator(fake).generate(
        request=request,
        baseline_scenarios=baseline,
        model="test-model",
    )

    assert [scenario.id for scenario in result.scenarios] == ["OWASP-001"]
