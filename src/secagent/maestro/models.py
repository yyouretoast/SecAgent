"""Strict Pydantic contracts for the native MAESTRO adapter."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from secagent.maestro.taxonomy import MAESTRO_LAYERS, MaestroLayer


class _MaestroModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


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


class MaestroThreatReport(_MaestroModel):
    """Strict report envelope reserved for Milestone B model output parsing."""

    schema_version: str = "1.0"
    request_sha256: str = Field(min_length=1)
    findings: tuple[MaestroFinding, ...] = ()
    summary: str = ""
    model: str = Field(min_length=1)
    prompt_version: str = Field(min_length=1)


__all__ = [
    "MaestroAgent",
    "MaestroEdge",
    "MaestroFinding",
    "MaestroRequest",
    "MaestroThreatReport",
    "MaestroTool",
]
