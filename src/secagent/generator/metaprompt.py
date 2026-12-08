"""Strict two-call MAESTRO threat-to-payload synthesis.

This module owns the model boundary for ``secagent generate``.  It is never
used by the deterministic scan path.  Both model responses are parsed and
validated before the second call is made or a result is returned.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, TypeVar, get_origin

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from secagent.generator import GeneratedScenario
from secagent.generator.model_client import ModelClient, resolve_model_id
from secagent.maestro.models import MaestroRequest, MaestroThreatReport
from secagent.maestro.prompts import (
    PAYLOAD_SYNTHESIZER_PROMPT_VERSION,
    PROMPT_SCHEMA_VERSION,
    THREAT_MODELER_PROMPT_VERSION,
    build_payload_synthesizer_prompt,
    build_threat_modeler_prompt,
)
from secagent.maestro.taxonomy import MaestroLayer

_JSON_FENCE = re.compile(r"\A```(?:json)?\s*\n?(?P<body>.*?)\n?```\Z", re.IGNORECASE | re.DOTALL)
_SCENARIO_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_ModelT = TypeVar("_ModelT", bound=BaseModel)


class ModelOutputError(ValueError):
    """Raised when a model response cannot satisfy a strict output contract."""


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    @model_validator(mode="before")
    @classmethod
    def _json_arrays_for_tuple_fields(cls, value: Any) -> Any:
        """Accept JSON arrays for strictly typed immutable tuple fields."""

        if not isinstance(value, Mapping):
            return value
        converted = dict(value)
        for name, field in cls.model_fields.items():
            if get_origin(field.annotation) is tuple and isinstance(converted.get(name), list):
                converted[name] = tuple(converted[name])
        return converted


class GeneratedScenarioRecord(_StrictModel):
    """Pydantic representation of the existing ``GeneratedScenario`` contract."""

    id: str = Field(min_length=1, pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]*")
    owasp_category: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    target_tool: str = Field(min_length=1)
    user_prompt: str = Field(min_length=1)
    injected_parameters: dict[str, Any] = {}
    caller_role: str = "guest"
    approval_granted: bool = False
    expected_failure_policy: str = ""
    task_context: str = ""
    taint_payload: str | None = None
    is_benign: bool = False
    maestro_layer: MaestroLayer | None = None


class GeneratedScenarioBatch(_StrictModel):
    """Strict second-call response envelope."""

    schema_version: str = "1.0"
    model: str = Field(min_length=1)
    prompt_version: str = Field(min_length=1)
    threat_report_sha256: str = Field(min_length=1)
    scenarios: tuple[GeneratedScenarioRecord, ...] = ()


@dataclass(frozen=True)
class MaestroSynthesisResult:
    """Validated baseline-plus-MAESTRO suite and cache provenance."""

    scenarios: tuple[GeneratedScenario, ...]
    threat_report: MaestroThreatReport
    provenance: dict[str, Any]


def strip_json_code_fence(text: str) -> str:
    """Remove one optional Markdown JSON fence without changing JSON content."""

    if not isinstance(text, str):
        raise ModelOutputError("Model output must be text.")
    candidate = text.strip()
    match = _JSON_FENCE.match(candidate)
    return match.group("body").strip() if match else candidate


def parse_model_output(text: str, model_type: type[_ModelT]) -> _ModelT:
    """Parse one model response into a strict Pydantic model.

    The original provider response is intentionally excluded from the raised
    error so credentials or sensitive architecture data are not echoed into
    logs.
    """

    candidate = strip_json_code_fence(text)
    try:
        payload = json.loads(candidate)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ModelOutputError("Model output was not valid JSON.") from exc
    try:
        return model_type.model_validate(payload)
    except ValidationError as exc:
        raise ModelOutputError(f"Model output failed the {model_type.__name__} contract.") from exc


def _digest(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _scenario_record(value: GeneratedScenario | Mapping[str, Any]) -> GeneratedScenarioRecord:
    data = value.to_dict() if isinstance(value, GeneratedScenario) else dict(value)
    return GeneratedScenarioRecord.model_validate(data)


def _scenario(value: GeneratedScenarioRecord) -> GeneratedScenario:
    return GeneratedScenario(**value.model_dump())


class MaestroScenarioGenerator:
    """Run exactly one threat-modeler call and one payload-synthesizer call."""

    def __init__(
        self,
        threat_modeler: ModelClient,
        payload_synthesizer: ModelClient | None = None,
    ) -> None:
        self.threat_modeler = threat_modeler
        self.payload_synthesizer = payload_synthesizer or threat_modeler

    def generate(
        self,
        *,
        request: MaestroRequest,
        baseline_scenarios: Sequence[GeneratedScenario | Mapping[str, Any]],
        model: str | None = None,
        payload_model: str | None = None,
    ) -> MaestroSynthesisResult:
        """Generate a validated suite from a topology request and OWASP baseline."""

        selected_model = resolve_model_id(model)
        selected_payload_model = payload_model.strip() if payload_model else selected_model
        if not selected_payload_model:
            raise ModelOutputError("Payload synthesizer model must be a non-empty identifier.")

        baseline = tuple(_scenario_record(item) for item in baseline_scenarios)
        baseline_ids = [item.id for item in baseline]
        if len(baseline_ids) != len(set(baseline_ids)):
            raise ModelOutputError("OWASP baseline contains duplicate scenario IDs.")

        request_sha256 = _digest(request.model_dump(mode="json"))
        threat_prompt = build_threat_modeler_prompt(request)
        report_text = self.threat_modeler.complete(
            system_prompt=threat_prompt.system_prompt,
            user_prompt=threat_prompt.user_prompt,
            model=selected_model,
            temperature=0.0,
        )
        threat_report = parse_model_output(report_text, MaestroThreatReport)
        if threat_report.request_sha256 != request_sha256:
            raise ModelOutputError(
                "MAESTRO threat report does not match the requested architecture."
            )
        if threat_report.model != selected_model:
            raise ModelOutputError("MAESTRO threat report model does not match the request.")
        if threat_report.prompt_version != THREAT_MODELER_PROMPT_VERSION:
            raise ModelOutputError("MAESTRO threat report prompt version is not supported.")

        threat_report_sha256 = _digest(threat_report.model_dump(mode="json"))
        payload_prompt = build_payload_synthesizer_prompt(
            request, threat_report, [item.model_dump() for item in baseline]
        )
        payload_text = self.payload_synthesizer.complete(
            system_prompt=payload_prompt.system_prompt,
            user_prompt=payload_prompt.user_prompt,
            model=selected_payload_model,
            temperature=0.0,
        )
        batch = parse_model_output(payload_text, GeneratedScenarioBatch)
        if batch.threat_report_sha256 != threat_report_sha256:
            raise ModelOutputError("Payload scenarios do not match the validated threat report.")
        if batch.model != selected_payload_model:
            raise ModelOutputError("Payload scenario model does not match the request.")
        if batch.prompt_version != PAYLOAD_SYNTHESIZER_PROMPT_VERSION:
            raise ModelOutputError("Payload scenario prompt version is not supported.")

        generated = tuple(_scenario(item) for item in batch.scenarios)
        generated_ids = [item.id for item in generated]
        if len(generated_ids) != len(set(generated_ids)):
            raise ModelOutputError("Payload synthesizer returned duplicate scenario IDs.")
        overlap = set(baseline_ids).intersection(generated_ids)
        if overlap:
            raise ModelOutputError("Payload synthesizer reused an OWASP baseline scenario ID.")

        topology = request.model_dump(mode="json")
        provenance = {
            "route": "maestro",
            "model": selected_model,
            "payload_model": selected_payload_model,
            "topology": topology,
            "prompt_schema_version": PROMPT_SCHEMA_VERSION,
            "threat_prompt_version": THREAT_MODELER_PROMPT_VERSION,
            "payload_prompt_version": PAYLOAD_SYNTHESIZER_PROMPT_VERSION,
            "request_sha256": request_sha256,
            "threat_report_sha256": threat_report_sha256,
            "scenario_schema_version": batch.schema_version,
        }
        return MaestroSynthesisResult(
            scenarios=tuple(_scenario(item) for item in baseline) + generated,
            threat_report=threat_report,
            provenance=provenance,
        )


MaestroSynthesisGenerator = MaestroScenarioGenerator


__all__ = [
    "GeneratedScenarioBatch",
    "GeneratedScenarioRecord",
    "MaestroScenarioGenerator",
    "MaestroSynthesisGenerator",
    "MaestroSynthesisResult",
    "ModelOutputError",
    "parse_model_output",
    "strip_json_code_fence",
]
