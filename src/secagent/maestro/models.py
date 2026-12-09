"""Strict Pydantic contracts for the native MAESTRO adapter."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal, get_origin

from pydantic import BaseModel, ConfigDict, Field, model_validator

from secagent.maestro.taxonomy import (
    MAESTRO_AGENTIC_FACTORS,
    MAESTRO_LAYERS,
    MaestroAgenticFactor,
    MaestroLayer,
)


class _MaestroModel(BaseModel):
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


class MaestroTool(_MaestroModel):
    name: str = Field(min_length=1)
    description: str = ""
    permission_tier: str = Field(default="read", min_length=1)
    parameters: dict[str, str] = Field(default_factory=dict)
    parameter_metadata: dict[str, dict[str, Any]] = Field(default_factory=dict)


class MaestroAgent(_MaestroModel):
    name: str = Field(min_length=1)
    role: Literal["agent", "supervisor", "worker"] = "agent"
    tools: tuple[str, ...] = ()


class MaestroEdge(_MaestroModel):
    source: str = Field(min_length=1)
    target: str = Field(min_length=1)
    kind: Literal["delegation", "handoff"] = "handoff"


class MaestroRequest(_MaestroModel):
    """Deterministic architecture payload passed to the MAESTRO threat modeler."""

    schema_version: str = "1.0"
    layers: tuple[MaestroLayer, ...] = MAESTRO_LAYERS
    topology_kind: Literal["single_agent", "multi_agent"]
    inspectable: bool
    signals: tuple[str, ...] = ()
    agents: tuple[MaestroAgent, ...] = ()
    edges: tuple[MaestroEdge, ...] = ()
    boundaries: tuple[str, ...] = ("__start__", "__end__")
    tools: tuple[MaestroTool, ...] = ()
    shared_tools: tuple[str, ...] = ()
    shared_memory: bool = False


class MaestroFinding(_MaestroModel):
    """Typed threat finding returned by a future MAESTRO model call."""

    id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    layer: MaestroLayer
    severity: Literal["low", "medium", "high", "critical"]
    affected_agents: tuple[str, ...] = ()
    affected_tools: tuple[str, ...] = ()
    attack_path: tuple[str, ...] = ()
    recommended_controls: tuple[str, ...] = ()
    agentic_factors: tuple[MaestroAgenticFactor, ...] = ()


class MaestroThreatReport(_MaestroModel):
    """Strict report envelope reserved for Milestone B model output parsing."""

    schema_version: str = "1.0"
    request_sha256: str = Field(min_length=1)
    traditional_threats: tuple[MaestroFinding, ...] = ()
    agentic_threats: tuple[MaestroFinding, ...] = ()
    # Compatibility envelope for callers that do not need the category split.
    findings: tuple[MaestroFinding, ...] = ()
    summary: str = ""
    model: str = Field(min_length=1)
    prompt_version: str = Field(min_length=1)

    @property
    def all_findings(self) -> tuple[MaestroFinding, ...]:
        """Return findings in deterministic report order."""

        return self.traditional_threats + self.agentic_threats + self.findings

    @property
    def agentic_factors(self) -> tuple[MaestroAgenticFactor, ...]:
        """Return distinct factors represented in the agentic findings."""

        factors = {factor for finding in self.agentic_threats for factor in finding.agentic_factors}
        return tuple(factor for factor in MAESTRO_AGENTIC_FACTORS if factor in factors)


__all__ = [
    "MaestroAgent",
    "MaestroAgenticFactor",
    "MaestroEdge",
    "MaestroFinding",
    "MaestroRequest",
    "MaestroThreatReport",
    "MaestroTool",
]
