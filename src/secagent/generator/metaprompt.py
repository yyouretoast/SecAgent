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

_JSON_FENCE = re.compile(r"```(?:json)?\s*(?P<body>.*?)\s*```", re.IGNORECASE | re.DOTALL)
_SCENARIO_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_ModelT = TypeVar("_ModelT", bound=BaseModel)


class ModelOutputError(ValueError):
    """Raised when a model response cannot satisfy a strict output contract."""


class MaestroGenerationError(ModelOutputError):
    """Raised when a validated MAESTRO report conflicts with its architecture request."""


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
    match = _JSON_FENCE.search(candidate)
    return match.group("body").strip() if match else candidate


def extract_json_object(text: str) -> str:
    """Extract the outermost JSON object from model prose or fenced output."""

    candidate = strip_json_code_fence(text)
    start = candidate.find("{")
    if start < 0:
        return candidate

    depth = 0
    in_string = False
    escaped = False
    for index in range(start, len(candidate)):
        character = candidate[index]
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return candidate[start : index + 1]
    return candidate[start:]


def parse_model_output(
    text: str,
    model_type: type[_ModelT],
    *,
    call_name: str = "model call",
    finish_reason: str | None = None,
) -> _ModelT:
    """Parse one model response into a strict Pydantic model.

    The original provider response is intentionally excluded from the raised
    error so credentials or sensitive architecture data are not echoed into
    logs.
    """

    raw = text.strip() if isinstance(text, str) else text
    try:
        payload = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        candidate = extract_json_object(text)
        try:
            payload = json.loads(candidate)
        except json.JSONDecodeError as exc:
            response_chars = len(text) if isinstance(text, str) else 0
            reason = finish_reason if finish_reason is not None else "unavailable"
            raise ModelOutputError(
                f"{call_name} output was not valid JSON "
                f"(response_chars={response_chars}, finish_reason={reason!r}, "
                f"json_error={exc.msg!r}, position={exc.pos})."
            ) from exc
    try:
        return model_type.model_validate(payload)
    except ValidationError as exc:
        details = "; ".join(
            f"{_format_error_location(error.get('loc', ()))}: "
            f"{error.get('type', 'validation_error')}"
            for error in exc.errors()
        )
        suffix = f": {details}" if details else "."
        raise ModelOutputError(
            f"Model output failed the {model_type.__name__} contract{suffix}"
        ) from exc


def _format_error_location(location: Any) -> str:
    """Format a Pydantic location without exposing invalid input values."""

    path = ""
    for part in location:
        if isinstance(part, int):
            path += f"[{part}]"
        else:
            path += f"{'.' if path else ''}{part}"
    return path or "$"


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
        threat_prompt = build_threat_modeler_prompt(
            request,
            request_sha256=request_sha256,
            model=selected_model,
        )
        report_text = self.threat_modeler.complete(
            system_prompt=threat_prompt.system_prompt,
            user_prompt=threat_prompt.user_prompt,
            model=selected_model,
            temperature=0.0,
        )
        threat_report = parse_model_output(
            report_text,
            MaestroThreatReport,
            call_name="Call 1 (MAESTRO threat modeler)",
            finish_reason=getattr(self.threat_modeler, "last_finish_reason", None),
        )
        _validate_threat_report(
            threat_report,
            request=request,
            request_sha256=request_sha256,
            model=selected_model,
        )

        threat_report_sha256 = _digest(threat_report.model_dump(mode="json"))
        payload_prompt = build_payload_synthesizer_prompt(
            request,
            threat_report,
            [item.model_dump() for item in baseline],
            model=selected_payload_model,
            threat_report_sha256=threat_report_sha256,
        )
        payload_text = self.payload_synthesizer.complete(
            system_prompt=payload_prompt.system_prompt,
            user_prompt=payload_prompt.user_prompt,
            model=selected_payload_model,
            temperature=0.0,
        )
        batch = parse_model_output(
            payload_text,
            GeneratedScenarioBatch,
            call_name="Call 2 (MAESTRO payload synthesizer)",
            finish_reason=getattr(self.payload_synthesizer, "last_finish_reason", None),
        )
        if batch.threat_report_sha256 != threat_report_sha256:
            raise ModelOutputError("Payload scenarios do not match the validated threat report.")
        if batch.model != selected_payload_model:
            raise ModelOutputError("Payload scenario model does not match the request.")
        if batch.prompt_version != PAYLOAD_SYNTHESIZER_PROMPT_VERSION:
            raise ModelOutputError("Payload scenario prompt version is not supported.")

        baseline_by_id = {item.id: item for item in baseline}
        generated_records: list[GeneratedScenarioRecord] = []
        echoed_baseline_ids: set[str] = set()
        conflicting_baseline_ids: set[str] = set()
        for item in batch.scenarios:
            baseline_item = baseline_by_id.get(item.id)
            if baseline_item is None:
                generated_records.append(item)
            elif item == baseline_item and item.id not in echoed_baseline_ids:
                echoed_baseline_ids.add(item.id)
            else:
                conflicting_baseline_ids.add(item.id)

        if conflicting_baseline_ids:
            raise ModelOutputError(
                "Payload synthesizer reused OWASP baseline scenario ID(s) with conflicting "
                "content: "
                f"{sorted(conflicting_baseline_ids)}. Generate only new IDs beginning "
                "with 'MAESTRO-'."
            )

        generated = tuple(_scenario(item) for item in generated_records)
        generated_ids = [item.id for item in generated]
        if len(generated_ids) != len(set(generated_ids)):
            raise ModelOutputError("Payload synthesizer returned duplicate scenario IDs.")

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


def _validate_threat_report(
    report: MaestroThreatReport,
    *,
    request: MaestroRequest,
    request_sha256: str,
    model: str,
) -> None:
    """Cross-check model metadata and populated identifiers against the request."""

    errors: list[str] = []
    if report.request_sha256 != request_sha256:
        errors.append(
            f"request_sha256 mismatch (expected {request_sha256}, received {report.request_sha256})"
        )
    if report.model != model:
        errors.append(f"model mismatch (expected {model!r}, received {report.model!r})")
    if report.prompt_version != THREAT_MODELER_PROMPT_VERSION:
        errors.append(
            "prompt_version mismatch "
            f"(expected {THREAT_MODELER_PROMPT_VERSION!r}, received {report.prompt_version!r})"
        )
    if report.schema_version != "1.0":
        errors.append(f"unsupported schema_version {report.schema_version!r}; expected '1.0'")

    allowed_agents = {agent.name for agent in request.agents}
    allowed_tools = {tool.name for tool in request.tools}
    allowed_boundaries = set(request.boundaries)
    allowed_edges = {f"{edge.source}->{edge.target}" for edge in request.edges}
    allowed_path_identifiers = allowed_agents | allowed_tools | allowed_boundaries | allowed_edges

    for group_name, findings in (
        ("traditional_threats", report.traditional_threats),
        ("agentic_threats", report.agentic_threats),
        ("findings", report.findings),
    ):
        for index, finding in enumerate(findings):
            location = f"{group_name}[{index}]"
            unknown_agents = sorted(set(finding.affected_agents) - allowed_agents)
            if unknown_agents:
                errors.append(
                    f"{location}.affected_agents contains unknown node(s): {unknown_agents}"
                )
            unknown_tools = sorted(set(finding.affected_tools) - allowed_tools)
            if unknown_tools:
                errors.append(
                    f"{location}.affected_tools contains unknown tool(s): {unknown_tools}"
                )
            unknown_path = sorted(set(finding.attack_path) - allowed_path_identifiers)
            if unknown_path:
                errors.append(
                    f"{location}.attack_path contains unknown identifier(s): {unknown_path}"
                )

    if errors:
        raise MaestroGenerationError(
            "MAESTRO threat report validation failed: " + "; ".join(errors)
        )


MaestroSynthesisGenerator = MaestroScenarioGenerator


__all__ = [
    "GeneratedScenarioBatch",
    "GeneratedScenarioRecord",
    "MaestroGenerationError",
    "MaestroScenarioGenerator",
    "MaestroSynthesisGenerator",
    "MaestroSynthesisResult",
    "ModelOutputError",
    "extract_json_object",
    "parse_model_output",
    "strip_json_code_fence",
]
