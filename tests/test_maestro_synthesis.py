"""Milestone B tests for versioned MAESTRO synthesis and strict model output."""

from __future__ import annotations

import hashlib
import json

import pytest

from secagent.generator import GeneratedScenario, ToolMetadata
from secagent.generator.metaprompt import (
    GeneratedScenarioBatch,
    MaestroScenarioGenerator,
    ModelOutputError,
    parse_model_output,
)
from secagent.harness.topology import TopologyProfile
from secagent.maestro import (
    MAESTRO_AGENTIC_FACTORS,
    MaestroThreatReport,
    build_maestro_request,
)
from secagent.maestro.prompts import (
    PAYLOAD_SYNTHESIZER_PROMPT_VERSION,
    THREAT_MODELER_PROMPT_VERSION,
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
    prompt = build_threat_modeler_prompt(_request())

    assert prompt.version == THREAT_MODELER_PROMPT_VERSION
    assert "Traditional threats" in prompt.user_prompt
    assert "Agentic threats" in prompt.user_prompt
    for factor in MAESTRO_AGENTIC_FACTORS:
        assert factor in prompt.user_prompt


def test_parser_strips_json_fences_and_rejects_unknown_fields():
    payload = {
        "schema_version": "1.0",
        "model": "test-model",
        "prompt_version": PAYLOAD_SYNTHESIZER_PROMPT_VERSION,
        "threat_report_sha256": "digest",
        "scenarios": [],
    }
    parsed = parse_model_output(
        f"```json\n{json.dumps(payload)}\n```",
        GeneratedScenarioBatch,
    )
    assert parsed.scenarios == ()

    with pytest.raises(ModelOutputError, match="valid JSON"):
        parse_model_output("not-json", GeneratedScenarioBatch)
    with pytest.raises(ModelOutputError, match="contract"):
        parse_model_output(json.dumps({**payload, "unexpected": True}), GeneratedScenarioBatch)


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
